import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  Balance, AddressInfo, WalletTx, TxFilters, SendPreview,
  AddressValidation, Utxo, WalletInfo, BlockchainInfo,
  NetworkInfo, MempoolInfo, PeerInfo, NetworkTotals, MiningInfo,
  SyncProgressEvent, WalletBalanceChangedEvent, WalletTxReceivedEvent,
  MiningHashrateEvent, MiningBlockFoundEvent, BlockConnectedEvent,
  BlockDisconnectedEvent, WalletTxConfirmedEvent, WalletTxDroppedEvent,
  PeerConnectedEvent, PeerDisconnectedEvent, NetworkTrafficEvent,
  MiningStatusEvent,
} from '$lib/types';

// Command wrappers
export async function getBalance() {
  return invoke<Balance>('get_balance');
}

export async function getNewAddress(label?: string) {
  return invoke<AddressInfo>('get_new_address', { label });
}

export async function listAddresses() {
  return invoke<AddressInfo[]>('list_addresses');
}

export async function updateAddressLabel(address: string, label: string) {
  return invoke<void>('update_address_label', { address, label });
}

export async function listTransactions(filters?: TxFilters) {
  return invoke<WalletTx[]>('list_transactions', { filters });
}

export async function previewSend(address: string, amount: number) {
  return invoke<SendPreview>('preview_send', { address, amount });
}

export async function sendCoins(address: string, amount: number, utxoSnapshotHash: string) {
  return invoke<{ txid: string }>('send_coins', { address, amount, utxoSnapshotHash });
}

export async function validateAddress(address: string) {
  return invoke<AddressValidation>('validate_address', { address });
}

export async function listUnspent() {
  return invoke<Utxo[]>('list_unspent');
}

export async function getWalletInfo() {
  return invoke<WalletInfo>('get_wallet_info');
}

export async function getBlockchainInfo() {
  return invoke<BlockchainInfo>('get_blockchain_info');
}

export async function getNetworkInfo() {
  return invoke<NetworkInfo>('get_network_info');
}

export async function getMempoolInfo() {
  return invoke<MempoolInfo>('get_mempool_info');
}

export async function getPeerInfo() {
  return invoke<PeerInfo[]>('get_peer_info');
}

export async function getNetworkTotals() {
  return invoke<NetworkTotals>('get_network_totals');
}

export async function getMiningInfo() {
  return invoke<MiningInfo>('get_mining_info');
}

export async function executeRpc(method: string, params: unknown = []) {
  return invoke<unknown>('execute_rpc', { method, params });
}

export async function startMining(address: string, threads?: number) {
  return invoke<void>('start_mining', { address, threads });
}

export async function stopMining() {
  return invoke<void>('stop_mining');
}

// Event listeners
export function onSyncProgress(callback: (event: SyncProgressEvent) => void): Promise<UnlistenFn> {
  return listen('sync_progress', (e) => callback(e.payload as SyncProgressEvent));
}

export function onBalanceChanged(callback: (event: WalletBalanceChangedEvent) => void): Promise<UnlistenFn> {
  return listen('wallet_balance_changed', (e) => callback(e.payload as WalletBalanceChangedEvent));
}

export function onTxReceived(callback: (event: WalletTxReceivedEvent) => void): Promise<UnlistenFn> {
  return listen('wallet_tx_received', (e) => callback(e.payload as WalletTxReceivedEvent));
}

export function onMiningHashrate(callback: (event: MiningHashrateEvent) => void): Promise<UnlistenFn> {
  return listen('mining_hashrate', (e) => callback(e.payload as MiningHashrateEvent));
}

export function onBlockFound(callback: (event: MiningBlockFoundEvent) => void): Promise<UnlistenFn> {
  return listen('mining_block_found', (e) => callback(e.payload as MiningBlockFoundEvent));
}

export function onBlockConnected(callback: (event: BlockConnectedEvent) => void): Promise<UnlistenFn> {
  return listen('block_connected', (e) => callback(e.payload as BlockConnectedEvent));
}

export function onBlockDisconnected(callback: (event: BlockDisconnectedEvent) => void): Promise<UnlistenFn> {
  return listen('block_disconnected', (e) => callback(e.payload as BlockDisconnectedEvent));
}

export function onTxConfirmed(callback: (event: WalletTxConfirmedEvent) => void): Promise<UnlistenFn> {
  return listen('wallet_tx_confirmed', (e) => callback(e.payload as WalletTxConfirmedEvent));
}

export function onTxDropped(callback: (event: WalletTxDroppedEvent) => void): Promise<UnlistenFn> {
  return listen('wallet_tx_dropped', (e) => callback(e.payload as WalletTxDroppedEvent));
}

export function onPeerConnected(callback: (event: PeerConnectedEvent) => void): Promise<UnlistenFn> {
  return listen('peer_connected', (e) => callback(e.payload as PeerConnectedEvent));
}

export function onPeerDisconnected(callback: (event: PeerDisconnectedEvent) => void): Promise<UnlistenFn> {
  return listen('peer_disconnected', (e) => callback(e.payload as PeerDisconnectedEvent));
}

export function onNetworkTraffic(callback: (event: NetworkTrafficEvent) => void): Promise<UnlistenFn> {
  return listen('network_traffic', (e) => callback(e.payload as NetworkTrafficEvent));
}

export function onMiningStatus(callback: (event: MiningStatusEvent) => void): Promise<UnlistenFn> {
  return listen('mining_status', (e) => callback(e.payload as MiningStatusEvent));
}
