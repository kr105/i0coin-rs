// SPDX-License-Identifier: Apache-2.0

use std::{
	collections::VecDeque,
	ffi::CStr,
	io::{Cursor, Read},
	net::IpAddr,
	sync::Arc,
};

use anyhow::{Context, Result, anyhow};
use bitflags::bitflags;
use byteorder::{LittleEndian, ReadBytesExt};
use sha2::{Digest, Sha256};
use tokio::{
	io::AsyncWriteExt,
	net::{TcpListener, tcp::OwnedWriteHalf},
	sync::Mutex,
};
use tracing::{debug, info, trace, warn};

use crate::{
	nodes::{NodeManager, NodeState, node_connection_loop},
	types::block::V2_HEADER_SIZE,
	utils::ipv4_to_mapped_ipv6,
};

// Re-export codec functions for backwards compatibility within the crate
pub use i0coin_consensus::codec::{decode_varint, decode_varstr, write_varint, write_varstr};

pub mod message_addr;
pub mod message_getheaders;
pub mod message_headers;
pub mod message_headers_v2;
pub mod message_inv;
pub mod message_version;

const fn max_headers2_payload_size() -> usize {
	#[allow(clippy::cast_possible_truncation)]
	let count_prefix = i0coin_consensus::codec::varint_size(message_headers_v2::MAX_HEADERS_V2_PER_MSG as u64) as usize;

	count_prefix + message_headers_v2::MAX_HEADERS_V2_PER_MSG * V2_HEADER_SIZE
}

/// Absolute ceiling for any network message (8MB, fits largest V2 block)
pub const MAX_MESSAGE_SIZE: usize = 8_000_000;

/// Maximum buffer size per peer connection
///
/// One full message payload plus the 24-byte protocol header is sufficient
/// for any well-behaved peer. The previous limit of `MAX_MESSAGE_SIZE * 2`
/// allowed ~64MB per peer, enabling memory exhaustion with many connections
pub const MAX_PEER_BUFFER: usize = MAX_MESSAGE_SIZE + 24;

/// Length of the command field in the network message
const COMMAND_LENGTH: usize = 12;

/// Network magic bytes for i0coin mainnet
const NET_MAGIC: [u8; 4] = [0xF1, 0xB2, 0xB3, 0xD4];

/// Returns the maximum allowed payload size for a given command.
/// Block and headers messages need larger limits due to `AuxPoW` data;
/// other messages use much smaller limits to prevent memory exhaustion
pub fn max_payload_size(command: &str) -> usize {
	match command {
		"block" => 8_000_000, // V2 max block size
		// Legacy headers may include large AuxPoW blobs restored from blocks.
		// Some real peers send valid batches slightly above 4 MB, so allow the
		// full message ceiling here and let the 2000-header parser bound the rest.
		"headers" => 8_000_000,
		"headers2" => max_headers2_payload_size(),
		"tx" => 1_000_000, // single transaction
		"getdata" | "inv" | "notfound" => 2_000_000,
		"addr" => 30_018, // 1000 entries * 30 bytes + overhead
		_ => 256_000,     // conservative default for other messages
	}
}

/// Thread-safe shared TCP writer for sending messages to a peer
pub type SharedTcpWriter = Arc<Mutex<OwnedWriteHalf>>;

/// Extension trait for sending protocol messages over a shared TCP writer
// Trait is only used within the crate; auto-trait bounds on the Future are not a concern
#[allow(async_fn_in_trait)]
pub trait SharedTcpWriterExt {
	/// Constructs and sends a protocol message with the given command and payload
	async fn send_message(&self, command: &str, payload: &[u8]) -> Result<()>;
}

impl SharedTcpWriterExt for SharedTcpWriter {
	async fn send_message(&self, command: &str, payload: &[u8]) -> Result<()> {
		let packet = Message::new(command, payload).map_err(|e| {
			warn!("Failed to construct message for command '{command}': {e}");
			e
		})?;

		if let Err(error) = self.lock().await.write_all(&packet.to_bytes()).await {
			warn!("Failed to send '{command}': {error:?}");
			return Err(anyhow!("Error in write_all: {error:?}"));
		}

		Ok(())
	}
}

/// Represents a network address in the i0coin protocol
#[derive(Debug, Hash, Eq, PartialEq)]
pub struct NetworkAddress {
	/// bitfield of features to be enabled for this connection
	pub services: ServiceMask,
	/// IPv6 address. Network byte order. IPv4 address is written as a 16 byte IPv4-mapped IPv6 address
	pub address: IpAddr,
	/// port number, network byte order
	pub port: u16,
}

impl NetworkAddress {
	/// Creates a new `NetworkAddress` with the given IP address and port
	pub fn new(address: IpAddr, port: u16) -> Self {
		let mut services = ServiceMask::empty();
		services.set(ServiceMask::NODE_NETWORK, true);

		Self {
			services,
			address,
			port,
		}
	}

	/// Converts the Address to a byte vector for network transmission
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(26);
		bytes.extend_from_slice(&self.services.bits().to_le_bytes());
		bytes.extend_from_slice(&self.address_to_network_bytes());
		bytes.extend_from_slice(&self.port.to_be_bytes());

		bytes
	}

	/// Decodes an Address from a slice of network bytes
	///
	/// # Panics
	/// Does not panic -- all slice indexing is guarded by a length == 26 check
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, std::io::Error> {
		if bytes.len() != 26 {
			return Err(std::io::Error::new(
				std::io::ErrorKind::InvalidData,
				"Invalid byte length for Address",
			));
		}

		// Slicing and try_into below are safe: length == 26 is checked above
		#[allow(clippy::indexing_slicing)]
		let services = ServiceMask::from_bits_truncate(u64::from_le_bytes(
			<[u8; 8]>::try_from(&bytes[0..8])
				.map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "services slice"))?,
		));

		#[allow(clippy::indexing_slicing)]
		let ip_bytes: [u8; 16] = <[u8; 16]>::try_from(&bytes[8..24])
			.map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "ip slice"))?;
		let address = IpAddr::from(ip_bytes).to_canonical();

		#[allow(clippy::indexing_slicing)]
		let port = u16::from_be_bytes(
			<[u8; 2]>::try_from(&bytes[24..26])
				.map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "port slice"))?,
		);

		Ok(Self {
			services,
			address,
			port,
		})
	}

	/// Converts the IP address to a 16-byte network order representation
	pub(crate) const fn address_to_network_bytes(&self) -> [u8; 16] {
		match &self.address {
			IpAddr::V4(ipv4) => ipv4_to_mapped_ipv6(*ipv4),
			IpAddr::V6(ipv6) => ipv6.octets(),
		}
	}
}

bitflags! {
	/// Represents the services offered by a node
	#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy)]
	pub struct ServiceMask: u64 {
		/// Node can serve full blocks
		const NODE_NETWORK = 1;

		/// Node can respond to getutxo requests (see BIP64)
		const NODE_GETUTXO = 2;

		/// Node supports Bloom filtering (see BIP111)
		const NODE_BLOOM = 4;

		/// Node supports segregated witness (see BIP144)
		const NODE_WITNESS = 8;

		/// Discontinued feature, was used for Xtreme Thinblocks
		const NODE_XTHIN = 16;

		/// Node supports compact block filters (see BIP157)
		const NODE_COMPACT_FILTERS = 64;

		/// Node is a pruned client with limited block serving capability
		const NODE_NETWORK_LIMITED = 1024;
	}
}

/// Distinguishes incomplete data (need more bytes) from corrupt data (bad magic, checksum, etc)
#[derive(Debug)]
pub enum MessageParseError {
	/// Not enough bytes yet -- wait for more data
	Incomplete,
	/// Data is corrupt -- disconnect the peer
	Corrupt(String),
}

impl std::fmt::Display for MessageParseError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Incomplete => write!(f, "incomplete message data"),
			Self::Corrupt(reason) => write!(f, "corrupt message: {reason}"),
		}
	}
}

impl std::error::Error for MessageParseError {}

/// Represents an i0coin network message
#[derive(Debug)]
pub struct Message {
	magic: [u8; 4],
	pub command: [u8; COMMAND_LENGTH],
	length: u32,
	checksum: u32,
	pub payload: Vec<u8>,
}

impl Message {
	/// Creates a new `NetworkMessage` with the given command and payload
	pub fn new(command: &str, payload: &[u8]) -> Result<Self> {
		if payload.len() > MAX_MESSAGE_SIZE {
			return Err(anyhow!(
				"payload size {} exceeds maximum {MAX_MESSAGE_SIZE}",
				payload.len()
			));
		}

		// Payload is validated <= MAX_MESSAGE_SIZE (2MB), fits in u32
		#[allow(clippy::cast_possible_truncation)]
		let mut msg = Self {
			magic: NET_MAGIC,
			command: [0; COMMAND_LENGTH],
			length: payload.len() as u32,
			checksum: 0,
			payload: payload.to_vec(),
		};

		msg.set_command(command)?;
		msg.checksum = msg.calculate_checksum();

		Ok(msg)
	}

	/// Sets the command for the message
	fn set_command(&mut self, command: &str) -> Result<()> {
		if !command.is_ascii() {
			return Err(anyhow!("Command contains non-ASCII characters"));
		}

		if command.len() >= COMMAND_LENGTH {
			return Err(anyhow!(
				"Command is too long (max {COMMAND_LENGTH} characters, plus NULL padding)"
			));
		}

		if command.is_empty() {
			return Err(anyhow!("Command is too short"));
		}

		// Copy command string into fixed-size array, leaving the last byte as 0
		// Slice is safe: command.len() < COMMAND_LENGTH is checked above
		#[allow(clippy::indexing_slicing)]
		self.command[..command.len()].copy_from_slice(command.as_bytes());

		Ok(())
	}

	/// Calculate the checksum for the message payload
	/// The checksum is the first 4 bytes of the double SHA256 hash of the payload
	fn calculate_checksum(&self) -> u32 {
		let mut hasher = Sha256::new();

		// First round of SHA256
		hasher.update(&self.payload);
		let first_hash = hasher.finalize_reset();

		// Second round of SHA256
		hasher.update(first_hash);
		let second_hash = hasher.finalize();

		// SHA256 produces exactly 32 bytes; [..4] always succeeds
		#[allow(clippy::indexing_slicing)]
		{
			let bytes = &second_hash[..4];
			u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
		}
	}

	/// Converts the `NetworkMessage` to a byte vector for network transmission
	pub fn to_bytes(&self) -> Vec<u8> {
		// Header (24 bytes) + payload; both operands are bounded so no overflow is possible
		#[allow(clippy::arithmetic_side_effects)]
		let mut bytes = Vec::with_capacity(24 + self.payload.len());
		bytes.extend_from_slice(&self.magic);
		bytes.extend_from_slice(&self.command);
		bytes.extend_from_slice(&self.length.to_le_bytes());
		bytes.extend_from_slice(&self.checksum.to_le_bytes());
		bytes.extend_from_slice(&self.payload);
		bytes
	}

	/// Decodes a `NetworkMessage` from a byte slice, returning the message and the number of bytes consumed
	pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), MessageParseError> {
		// Header size: magic(4) + command(COMMAND_LENGTH) + length(4) + checksum(4)
		let header_size = 4 + COMMAND_LENGTH + 4 + 4;

		if bytes.len() < header_size {
			return Err(MessageParseError::Incomplete);
		}

		let mut cursor = Cursor::new(bytes);

		// Read magic
		let mut magic = [0u8; 4];
		cursor
			.read_exact(&mut magic)
			.map_err(|e| MessageParseError::Corrupt(e.to_string()))?;

		if magic != NET_MAGIC {
			return Err(MessageParseError::Corrupt("invalid network magic".to_string()));
		}

		// Read command
		let mut command = [0u8; COMMAND_LENGTH];
		cursor
			.read_exact(&mut command)
			.map_err(|e| MessageParseError::Corrupt(e.to_string()))?;

		// Read length
		let length = cursor
			.read_u32::<LittleEndian>()
			.map_err(|e| MessageParseError::Corrupt(e.to_string()))?;

		// Validate length against per-command limit before allocating
		let cmd_str = CStr::from_bytes_until_nul(&command)
			.ok()
			.and_then(|c| c.to_str().ok())
			.unwrap_or("");
		let cmd_limit = max_payload_size(cmd_str);

		#[allow(clippy::cast_possible_truncation)]
		if length as usize > cmd_limit {
			return Err(MessageParseError::Corrupt(format!(
				"declared length {length} for '{cmd_str}' exceeds limit of {cmd_limit}"
			)));
		}

		// Read checksum
		let checksum = cursor
			.read_u32::<LittleEndian>()
			.map_err(|e| MessageParseError::Corrupt(e.to_string()))?;

		// length is u32, header_size is 24; can't overflow usize on 64-bit
		#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
		let total_size = header_size + length as usize;

		if bytes.len() < total_size {
			return Err(MessageParseError::Incomplete);
		}

		// Read payload; length <= MAX_MESSAGE_SIZE is validated above, safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut payload = vec![0u8; length as usize];
		cursor
			.read_exact(&mut payload)
			.map_err(|e| MessageParseError::Corrupt(e.to_string()))?;

		let msg = Self {
			magic,
			command,
			length,
			checksum,
			payload,
		};

		// Verify checksum
		let calculated_checksum = msg.calculate_checksum();
		if calculated_checksum != checksum {
			return Err(MessageParseError::Corrupt("checksum mismatch".to_string()));
		}

		Ok((msg, total_size))
	}
}

/// Represents the different types of network commands
#[derive(Debug, PartialEq, Eq)]
pub enum NetworkCommand {
	Version,
	Verack,
	Ping,
	Pong,
	Alert,
	GetAddr,
	Addr,
	Inv,
	GetData,
	NotFound,
	GetHeaders,
	Headers,
	Headers2,
	SendHeaders,
	Block,
	Tx,
	Mempool,
	GetBlocks,
	Unknown(String),
}

impl NetworkCommand {
	/// Parses a command string into a `NetworkCommand` variant
	pub(crate) fn from_command_str(s: &str) -> Self {
		// Protocol commands are always lowercase ASCII on the wire
		match s {
			"version" => Self::Version,
			"verack" => Self::Verack,
			"ping" => Self::Ping,
			"pong" => Self::Pong,
			"alert" => Self::Alert,
			"getaddr" => Self::GetAddr,
			"addr" => Self::Addr,
			"inv" => Self::Inv,
			"getdata" => Self::GetData,
			"notfound" => Self::NotFound,
			"getheaders" => Self::GetHeaders,
			"headers" => Self::Headers,
			"headers2" => Self::Headers2,
			"sendheaders" => Self::SendHeaders,
			"block" => Self::Block,
			"tx" => Self::Tx,
			"mempool" => Self::Mempool,
			"getblocks" => Self::GetBlocks,
			_ => Self::Unknown(s.to_string()),
		}
	}
}

/// Manages network messages and buffers incomplete messages
#[derive(Default)]
pub struct NetworkQueue {
	buffer: Vec<u8>,
	messages: VecDeque<Message>,
}

impl NetworkQueue {
	/// Creates a new empty `NetworkQueue`
	pub const fn new() -> Self {
		Self {
			buffer: Vec::new(),
			messages: VecDeque::new(),
		}
	}

	/// Processes incoming data, extracting complete messages and buffering incomplete ones
	pub fn process_incoming_data(&mut self, data: &[u8]) -> Result<()> {
		// Reject data that would push the buffer beyond safety limits
		// buffer.len() + data.len() is bounded by MAX_PEER_BUFFER; no overflow
		#[allow(clippy::arithmetic_side_effects)]
		if self.buffer.len() + data.len() > MAX_PEER_BUFFER {
			return Err(anyhow!("Buffer would exceed safety limit"));
		}

		self.buffer.extend_from_slice(data);

		let mut consumed = 0;
		loop {
			// consumed is always <= self.buffer.len() by construction
			#[allow(clippy::indexing_slicing)]
			match Message::from_bytes(&self.buffer[consumed..]) {
				Ok((message, len)) => {
					// consumed + len <= buffer.len() by construction, no overflow possible
					#[allow(clippy::arithmetic_side_effects)]
					{
						consumed += len;
					}
					self.messages.push_back(message);
				}
				Err(MessageParseError::Incomplete) => break,
				Err(MessageParseError::Corrupt(reason)) => {
					return Err(anyhow!("Corrupt message data: {reason}"));
				}
			}
		}

		if consumed > 0 {
			// Batch drain instead of per-message split_off
			self.buffer.drain(..consumed);

			// Reclaim memory if buffer is mostly empty but over-allocated
			#[allow(clippy::arithmetic_side_effects)]
			if self.buffer.capacity() > 65536 && self.buffer.len() < self.buffer.capacity() / 4 {
				self.buffer.shrink_to(self.buffer.len().max(8192));
			}
		}

		if self.buffer.len() > MAX_MESSAGE_SIZE {
			return Err(anyhow!("Buffer exceeds maximum message size"));
		}

		Ok(())
	}

	/// Retrieves the next complete message from the queue
	pub fn get_next_message(&mut self) -> Option<Message> {
		self.messages.pop_front()
	}
}

/// Starts the TCP listener for incoming peer connections
pub async fn listening_start(node_manager: Arc<NodeManager>, port: u16) -> Result<()> {
	// Rate limiter: track accepts per second to prevent fd exhaustion
	const MAX_ACCEPTS_PER_SECOND: u32 = 50;

	trace!("listening_start task started");

	let bind_addr = format!("0.0.0.0:{port}");
	let tcp_listener = TcpListener::bind(&bind_addr)
		.await
		.with_context(|| format!("failed to bind to {bind_addr}"))?;

	info!("Listening on {}", bind_addr);

	let mut accepts_this_second: u32 = 0;
	let mut second_start = tokio::time::Instant::now();

	loop {
		// Reset counter each second
		if second_start.elapsed() >= std::time::Duration::from_secs(1) {
			accepts_this_second = 0;
			second_start = tokio::time::Instant::now();
		}

		// Back off if too many accepts this second
		if accepts_this_second >= MAX_ACCEPTS_PER_SECOND {
			tokio::time::sleep(std::time::Duration::from_millis(100)).await;
			continue;
		}

		let connection = match tcp_listener.accept().await {
			Ok(handle) => handle,
			Err(error) => {
				warn!("Failed to accept connection: {:?}", error);
				tokio::time::sleep(std::time::Duration::from_millis(100)).await;
				continue;
			}
		};

		accepts_this_second = accepts_this_second.saturating_add(1);

		let (mut tcp_stream, socket_addr) = connection;

		let address = socket_addr.ip();
		let port = socket_addr.port();

		let nm = Arc::clone(&node_manager);

		if let Some(guard) = nm.insert_incoming(address, port) {
			tokio::spawn(async move {
				node_connection_loop(Arc::clone(&nm), address, tcp_stream).await;

				// Incoming connections can't be retried (we don't know their real port)
				nm.set_state(&address, NodeState::Dead);

				// Guard decrements incoming_count on drop, even if we panic above
				drop(guard);
			});
		} else {
			debug!("Dropping connection from {} as node exists already", address);

			_ = tcp_stream.shutdown().await;
		}
	}
}
