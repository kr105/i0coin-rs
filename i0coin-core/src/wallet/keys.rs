//! Wallet key storage and generation
//!
//! Manages ECDSA and Schnorr keypairs backed by a redb database.
//! Secret key material is zeroized on drop. Keys are stored unencrypted --
//! filesystem-level encryption is recommended for production use

use crate::script::engine::OutputType;
use anyhow::{Context, Result, bail};
use byteorder::{LittleEndian, ReadBytesExt};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// Maximum allowed label length in bytes when deserializing from storage
const MAX_LABEL_LEN: u32 = 4096;

/// Public key with compile-time type safety per output type
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletPublicKey {
	/// Compressed ECDSA public key
	Ecdsa([u8; 33]),
	/// X-only Schnorr public key
	Schnorr([u8; 32]),
}

/// A key tracked by the wallet
///
/// Secret key material is zeroized on drop to prevent it from lingering
/// in memory after the key is no longer needed
#[derive(Debug, Clone)]
pub struct WalletKey {
	/// Secret key bytes, None for watch-only imports
	pub secret_key: Option<[u8; 32]>,
	/// Public key, None for watch-only imports (only hash known from address)
	pub public_key: Option<WalletPublicKey>,
	/// Output type determines signature scheme
	pub output_type: OutputType,
	/// Chain height when this key was added to the wallet
	pub tracked_since: u32,
	/// User-assigned label
	pub label: String,
}

impl Drop for WalletKey {
	fn drop(&mut self) {
		if let Some(ref mut sk) = self.secret_key {
			sk.zeroize();
		}
	}
}

/// Generates a new keypair for the given output type
///
/// Returns (`secret_key`, `public_key`, `pubkey_hash`) where the hash is
/// blake3 of the public key bytes, matching the address module
pub fn generate_keypair(output_type: OutputType) -> Result<(Zeroizing<[u8; 32]>, WalletPublicKey, [u8; 32])> {
	use k256::ecdsa::SigningKey;
	use k256::elliptic_curve::rand_core::OsRng;

	let signing_key = SigningKey::random(&mut OsRng);
	let secret_bytes = Zeroizing::new(<[u8; 32]>::from(signing_key.to_bytes()));

	let (public_key, pk_bytes_for_hash) = match output_type {
		OutputType::Ecdsa => {
			let verifying_key = signing_key.verifying_key();
			let compressed = verifying_key.to_encoded_point(true);
			let bytes: [u8; 33] = compressed
				.as_bytes()
				.try_into()
				.context("compressed ECDSA key is not 33 bytes")?;
			(WalletPublicKey::Ecdsa(bytes), bytes.to_vec())
		}
		OutputType::Schnorr => {
			let verifying_key = signing_key.verifying_key();
			let point = verifying_key.to_encoded_point(true);
			// X-only: skip the 0x02/0x03 prefix byte
			let point_bytes = point.as_bytes();
			let x_bytes: [u8; 32] = point_bytes
				.get(1..33)
				.context("compressed point too short for x coordinate")?
				.try_into()
				.context("Schnorr x coordinate is not 32 bytes")?;
			(WalletPublicKey::Schnorr(x_bytes), x_bytes.to_vec())
		}
	};

	let pubkey_hash: [u8; 32] = *blake3::hash(&pk_bytes_for_hash).as_bytes();

	Ok((secret_bytes, public_key, pubkey_hash))
}

/// Generates a keypair and returns the secret as a plain array for callers
/// that need owned bytes (e.g. `WalletKey`). The caller is responsible for
/// zeroizing the returned bytes when done
pub fn generate_keypair_raw(output_type: OutputType) -> Result<([u8; 32], WalletPublicKey, [u8; 32])> {
	let (secret, pubkey, hash) = generate_keypair(output_type)?;
	Ok((*secret, pubkey, hash))
}

/// Serialization tag: no public key present
const PK_TAG_NONE: u8 = 0;
/// Serialization tag: ECDSA compressed public key (33 bytes follow)
const PK_TAG_ECDSA: u8 = 1;
/// Serialization tag: Schnorr x-only public key (32 bytes follow)
const PK_TAG_SCHNORR: u8 = 2;

impl WalletKey {
	/// Serializes this key for redb storage
	///
	/// Format: `[has_secret(1)][secret_key(32)?][pk_tag(1)][pubkey(32|33)?][output_type(1)][tracked_since(4 LE)][label_len(4 LE)][label_bytes]`
	///
	/// Returns an error if the label exceeds `MAX_LABEL_LEN` bytes
	pub fn to_bytes(&self) -> Result<Vec<u8>> {
		let mut buf = Vec::new();

		// Secret key
		match &self.secret_key {
			Some(sk) => {
				buf.push(1);
				buf.extend_from_slice(sk);
			}
			None => buf.push(0),
		}

		// Public key
		match &self.public_key {
			None => buf.push(PK_TAG_NONE),
			Some(WalletPublicKey::Ecdsa(pk)) => {
				buf.push(PK_TAG_ECDSA);
				buf.extend_from_slice(pk);
			}
			Some(WalletPublicKey::Schnorr(pk)) => {
				buf.push(PK_TAG_SCHNORR);
				buf.extend_from_slice(pk);
			}
		}

		// Output type
		buf.push(self.output_type.as_u8());

		// Tracked since (4 bytes LE)
		buf.extend_from_slice(&self.tracked_since.to_le_bytes());

		// Label (length-prefixed, validated symmetrically with from_bytes)
		let label_bytes = self.label.as_bytes();
		if label_bytes.len() > MAX_LABEL_LEN as usize {
			bail!("label length {} exceeds maximum {MAX_LABEL_LEN}", label_bytes.len());
		}
		#[allow(clippy::cast_possible_truncation)] // validated above
		let label_len = label_bytes.len() as u32;
		buf.extend_from_slice(&label_len.to_le_bytes());
		buf.extend_from_slice(label_bytes);

		Ok(buf)
	}

	/// Deserializes a key from redb storage bytes
	pub fn from_bytes(data: &[u8]) -> Result<Self> {
		let mut cursor = Cursor::new(data);

		// Secret key
		let has_secret = cursor.read_u8().context("reading has_secret flag")?;
		let secret_key = match has_secret {
			1 => {
				let mut sk = [0u8; 32];
				std::io::Read::read_exact(&mut cursor, &mut sk).context("reading secret key bytes")?;
				Some(sk)
			}
			0 => None,
			other => bail!("invalid has_secret flag: {other}"),
		};

		// Public key
		let pk_tag = cursor.read_u8().context("reading public key tag")?;
		let public_key = match pk_tag {
			PK_TAG_NONE => None,
			PK_TAG_ECDSA => {
				let mut pk = [0u8; 33];
				std::io::Read::read_exact(&mut cursor, &mut pk).context("reading ECDSA public key")?;
				Some(WalletPublicKey::Ecdsa(pk))
			}
			PK_TAG_SCHNORR => {
				let mut pk = [0u8; 32];
				std::io::Read::read_exact(&mut cursor, &mut pk).context("reading Schnorr public key")?;
				Some(WalletPublicKey::Schnorr(pk))
			}
			other => bail!("invalid public key tag: {other}"),
		};

		// Output type
		let output_byte = cursor.read_u8().context("reading output type")?;
		let output_type = OutputType::from_byte(output_byte).context("invalid output type in stored key")?;

		// Tracked since
		let tracked_since = cursor.read_u32::<LittleEndian>().context("reading tracked_since")?;

		// Label
		let label_len = cursor.read_u32::<LittleEndian>().context("reading label length")?;
		if label_len > MAX_LABEL_LEN {
			bail!("label length {label_len} exceeds maximum {MAX_LABEL_LEN}");
		}
		let mut label_bytes = vec![0u8; label_len as usize];
		std::io::Read::read_exact(&mut cursor, &mut label_bytes).context("reading label bytes")?;
		let label = String::from_utf8(label_bytes).context("label is not valid UTF-8")?;

		Ok(Self {
			secret_key,
			public_key,
			output_type,
			tracked_since,
			label,
		})
	}
}

const WALLET_KEYS: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("wallet_keys");

/// Persistent storage for wallet keys backed by redb
pub struct KeyStore {
	/// Database handle, shared with other wallet stores
	pub db: Arc<Database>,
}

impl KeyStore {
	/// Creates a `KeyStore` from a shared database handle
	///
	/// Creates the `wallet_keys` table if it does not exist
	pub fn new(db: Arc<Database>) -> Result<Self> {
		let txn = db.begin_write().context("begin write for table init")?;
		{
			txn.open_table(WALLET_KEYS).context("creating wallet_keys table")?;
		}
		txn.commit().context("committing table init")?;
		Ok(Self { db })
	}

	/// Opens a standalone database at the given path (mainly for tests)
	pub fn open(path: impl AsRef<Path>) -> Result<Self> {
		let db = Database::create(path.as_ref()).context("creating wallet database")?;
		Self::new(Arc::new(db))
	}

	/// Inserts or updates a key in the store
	pub fn insert(&self, hash: &[u8; 32], key: &WalletKey) -> Result<()> {
		let bytes = key.to_bytes()?;
		let txn = self.db.begin_write().context("begin write for insert")?;
		{
			let mut table = txn.open_table(WALLET_KEYS).context("opening wallet_keys table")?;
			table.insert(hash, bytes.as_slice()).context("inserting wallet key")?;
		}
		txn.commit().context("committing insert")?;
		Ok(())
	}

	/// Retrieves a key by its pubkey hash, returns None if not found
	pub fn get(&self, hash: &[u8; 32]) -> Result<Option<WalletKey>> {
		let txn = self.db.begin_read().context("begin read for get")?;
		let table = txn.open_table(WALLET_KEYS).context("opening wallet_keys table")?;
		match table.get(hash).context("reading wallet key")? {
			Some(guard) => Ok(Some(WalletKey::from_bytes(guard.value())?)),
			None => Ok(None),
		}
	}

	/// Checks whether a key with the given hash exists
	pub fn contains(&self, hash: &[u8; 32]) -> Result<bool> {
		let txn = self.db.begin_read().context("begin read for contains")?;
		let table = txn.open_table(WALLET_KEYS).context("opening wallet_keys table")?;
		let exists = table.get(hash).context("checking wallet key")?.is_some();
		Ok(exists)
	}

	/// Updates the label of an existing key
	///
	/// Returns an error if the key does not exist
	pub fn update_label(&self, hash: &[u8; 32], label: &str) -> Result<()> {
		let mut key = self
			.get(hash)?
			.context("key not found")?;
		key.label = label.to_string();
		self.insert(hash, &key)
	}

	/// Returns all keys as (hash, key) pairs
	pub fn list_all(&self) -> Result<Vec<([u8; 32], WalletKey)>> {
		let txn = self.db.begin_read().context("begin read for list_all")?;
		let table = txn.open_table(WALLET_KEYS).context("opening wallet_keys table")?;
		let mut result = Vec::new();
		for entry in table.iter().context("iterating wallet keys")? {
			let (key_guard, val_guard) = entry.context("reading wallet key entry")?;
			let hash: [u8; 32] = *key_guard.value();
			let key = WalletKey::from_bytes(val_guard.value())?;
			result.push((hash, key));
		}
		Ok(result)
	}

	/// Returns the first key in the store, or None if empty
	pub fn first_key(&self) -> Result<Option<([u8; 32], WalletKey)>> {
		let txn = self.db.begin_read().context("begin read for first_key")?;
		let table = txn.open_table(WALLET_KEYS).context("opening wallet_keys table")?;
		match table.first().context("reading first wallet key")? {
			Some((key_guard, val_guard)) => {
				let hash: [u8; 32] = *key_guard.value();
				let key = WalletKey::from_bytes(val_guard.value())?;
				Ok(Some((hash, key)))
			}
			None => Ok(None),
		}
	}

	/// Returns the total number of keys in the store
	pub fn count(&self) -> Result<u64> {
		let txn = self.db.begin_read().context("begin read for count")?;
		let table = txn.open_table(WALLET_KEYS).context("opening wallet_keys table")?;
		table.len().context("counting wallet keys")
	}

	/// Returns the number of watch-only keys (no secret key)
	pub fn watch_only_count(&self) -> Result<u64> {
		let txn = self.db.begin_read().context("begin read for watch_only_count")?;
		let table = txn.open_table(WALLET_KEYS).context("opening wallet_keys table")?;
		let mut count = 0u64;
		for entry in table.iter().context("iterating for watch_only_count")? {
			let (_key_guard, val_guard) = entry.context("reading wallet key entry")?;
			let key = WalletKey::from_bytes(val_guard.value())?;
			if key.secret_key.is_none() {
				count = count.checked_add(1).context("watch_only_count overflow")?;
			}
		}
		Ok(count)
	}

	/// Loads all key hashes and their output types into a `HashMap`
	///
	/// Used for efficient UTXO scanning during block processing
	pub fn load_key_set(&self) -> Result<std::collections::HashMap<[u8; 32], OutputType>> {
		let txn = self.db.begin_read().context("begin read for load_key_set")?;
		let table = txn.open_table(WALLET_KEYS).context("opening wallet_keys table")?;
		let mut map = std::collections::HashMap::new();
		for entry in table.iter().context("iterating for load_key_set")? {
			let (key_guard, val_guard) = entry.context("reading wallet key entry")?;
			let hash: [u8; 32] = *key_guard.value();
			let key = WalletKey::from_bytes(val_guard.value())?;
			map.insert(hash, key.output_type);
		}
		Ok(map)
	}
}
