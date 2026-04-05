// SPDX-License-Identifier: Apache-2.0

//! Shared helpers for RPC integration tests

use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use i0coin_core::chainstate::ChainState;
use i0coin_core::consensus::{ConsensusParams, ConsensusProfile};
use i0coin_core::mempool::Mempool;
use i0coin_core::nodes::NodeManager;
use i0coin_core::rpc::RpcState;
use i0coin_core::rpc::server;
use i0coin_core::storage::block_store::BlockStore;
use i0coin_core::types::block::BlockHeader;
use i0coin_core::types::hash::Hash256;
use reqwest::Client;
use serde_json::Value;
use tokio::sync::Mutex;

/// Auth credential used across all RPC tests
pub const AUTH_CREDENTIAL: &str = "__cookie__:testpassword123";

/// Dummy genesis header for tests
pub const fn test_genesis() -> BlockHeader {
	BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x1d00_ffff, 0)
}

/// Finds a free port by binding to port 0, recording the address, then dropping the listener
pub fn free_port() -> SocketAddr {
	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	listener.local_addr().unwrap()
}

/// Spins up an RPC server on a free port and returns the address
pub async fn spawn_server(datadir: &Path) -> SocketAddr {
	let genesis = test_genesis();
	let profile = Arc::new(ConsensusProfile::v1());
	let rpc_profile = Arc::clone(&profile);
	let node_manager = Arc::new(NodeManager::new(
		genesis,
		ConsensusParams::mainnet(),
		Arc::clone(&profile),
	));

	let mempool = Arc::new(tokio::sync::RwLock::new(Mempool::new(Arc::clone(&profile))));
	let block_store = Arc::new(BlockStore::open(datadir).unwrap());
	let chainstate = Arc::new(ChainState::open(datadir, 0, profile).unwrap());

	node_manager.set_mempool(Arc::clone(&mempool));
	node_manager.set_block_store(Arc::clone(&block_store));
	node_manager.set_chainstate(Arc::clone(&chainstate));

	let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
	let (_tip_tx, tip_rx) = tokio::sync::watch::channel(0u32);

	let state = Arc::new(RpcState {
		node_manager,
		chainstate,
		mempool,
		block_store,
		shutdown_tx: Mutex::new(Some(shutdown_tx)),
		datadir: datadir.to_path_buf(),
		wallet: None,
		profile: rpc_profile,
		params: ConsensusParams::mainnet(),
		tip_rx,
		mined_tx: None,
		longpoll_semaphore: Arc::new(tokio::sync::Semaphore::new(32)),
	});

	let addr = free_port();

	let server_state = Arc::clone(&state);
	tokio::spawn(async move {
		server::start(server_state, addr, AUTH_CREDENTIAL.to_string(), async {
			let _ = shutdown_rx.await;
		})
		.await
		.unwrap();
	});

	// Give the server a moment to bind
	tokio::time::sleep(std::time::Duration::from_millis(50)).await;

	addr
}

/// Spins up an RPC server with wallet on a free port and returns the address
#[allow(dead_code)]
pub async fn spawn_server_with_wallet(datadir: &Path) -> SocketAddr {
	let genesis = test_genesis();
	let profile = Arc::new(ConsensusProfile::v1());
	let rpc_profile = Arc::clone(&profile);
	let node_manager = Arc::new(NodeManager::new(
		genesis,
		ConsensusParams::mainnet(),
		Arc::clone(&profile),
	));

	let mempool = Arc::new(tokio::sync::RwLock::new(Mempool::new(Arc::clone(&profile))));
	let block_store = Arc::new(BlockStore::open(datadir).unwrap());
	let chainstate = Arc::new(ChainState::open(datadir, 0, profile).unwrap());

	node_manager.set_mempool(Arc::clone(&mempool));
	node_manager.set_block_store(Arc::clone(&block_store));
	node_manager.set_chainstate(Arc::clone(&chainstate));

	let wallet_dir = datadir.join("wallet");
	std::fs::create_dir_all(&wallet_dir).unwrap();
	let wallet = i0coin_core::wallet::Wallet::open(&wallet_dir).unwrap();

	let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
	let (_tip_tx, tip_rx) = tokio::sync::watch::channel(0u32);

	let state = Arc::new(RpcState {
		node_manager,
		chainstate,
		mempool,
		block_store,
		shutdown_tx: Mutex::new(Some(shutdown_tx)),
		datadir: datadir.to_path_buf(),
		wallet: Some(Arc::new(wallet)),
		profile: rpc_profile,
		params: ConsensusParams::mainnet(),
		tip_rx,
		mined_tx: None,
		longpoll_semaphore: Arc::new(tokio::sync::Semaphore::new(32)),
	});

	let addr = free_port();

	let server_state = Arc::clone(&state);
	tokio::spawn(async move {
		server::start(server_state, addr, AUTH_CREDENTIAL.to_string(), async {
			let _ = shutdown_rx.await;
		})
		.await
		.unwrap();
	});

	// Give the server a moment to bind
	tokio::time::sleep(std::time::Duration::from_millis(50)).await;

	addr
}

/// Sends a JSON-RPC request with Basic auth, returns the parsed JSON response
#[allow(dead_code)] // not all test binaries use this helper
pub async fn rpc_request(client: &Client, addr: SocketAddr, body: &Value) -> Value {
	let encoded = BASE64.encode(AUTH_CREDENTIAL);
	client
		.post(format!("http://{addr}/"))
		.header("Authorization", format!("Basic {encoded}"))
		.json(body)
		.send()
		.await
		.unwrap()
		.json()
		.await
		.unwrap()
}
