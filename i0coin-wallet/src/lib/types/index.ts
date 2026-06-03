export interface Balance {
  confirmed: number;
  unconfirmed: number;
  immature: number;
}

export interface AddressInfo {
  address: string;
  pubkey: string;
  label: string;
}

export interface WalletTx {
  txid: string;
  amount: number;
  confirmations: number;
  date: number;
  label: string;
  tx_type: 'sent' | 'received' | 'mined';
  address: string;
}

export interface TxFilters {
  date_from?: number;
  date_to?: number;
  tx_type?: 'sent' | 'received' | 'mined' | 'all';
  search?: string;
  limit?: number;
  offset?: number;
}

export interface SendPreview {
  fee: number;
  total: number;
  change: number;
  input_count: number;
  utxo_snapshot_hash: string;
}

export interface AddressValidation {
  valid: boolean;
  is_mine: boolean;
  label: string;
}

export interface Utxo {
  txid: string;
  vout: number;
  amount: number;
  address: string;
  confirmations: number;
}

export interface WalletInfo {
  encrypted: boolean;
  locked: boolean;
  address_count: number;
  key_count: number;
}

export interface BlockchainInfo {
  blocks: number;
  best_hash: string;
  difficulty: number;
  sync_progress: number;
  chain: string;
  version: string;
}

export interface NetworkInfo {
  connections_in: number;
  connections_out: number;
  version: string;
  subversion: string;
}

export interface MempoolInfo {
  size: number;
  bytes: number;
}

export interface PeerInfo {
  addr: string;
  subver: string;
  ping: number;
  blocks: number;
  inbound: boolean;
}

export interface NetworkTotals {
  total_bytes_in: number;
  total_bytes_out: number;
}

export interface MiningInfo {
  active: boolean;
  hashrate: number;
  difficulty: number;
  blocks_found: number;
}

// Event payloads
export interface BlockConnectedEvent {
  height: number;
  hash: string;
  timestamp: number;
  tx_count: number;
}

export interface SyncProgressEvent {
  current: number;
  total: number;
  percent: number;
}

export interface WalletBalanceChangedEvent {
  confirmed: number;
  unconfirmed: number;
  immature: number;
}

export interface WalletTxReceivedEvent {
  txid: string;
  amount: number;
  address: string;
  label: string;
}

export interface MiningHashrateEvent {
  hashrate: number;
  unit: string;
}

export interface MiningBlockFoundEvent {
  height: number;
  hash: string;
  reward: number;
}

export interface BlockDisconnectedEvent {
  height: number;
  hash: string;
}

export interface WalletTxConfirmedEvent {
  txid: string;
  confirmations: number;
}

export interface WalletTxDroppedEvent {
  txid: string;
  reason: 'reorg' | 'conflict';
}

export interface PeerConnectedEvent {
  addr: string;
}

export interface PeerDisconnectedEvent {
  addr: string;
}

export interface NetworkTrafficEvent {
  bytes_in: number;
  bytes_out: number;
  timestamp: number;
}

export interface MiningStatusEvent {
  active: boolean;
  address: string;
  threads: number;
}

export interface WalletTxDetail extends WalletTx {
  block_hash?: string;
  block_height?: number;
  fee?: number;
  inputs?: Array<{ address: string; amount: number }>;
  outputs?: Array<{ address: string; amount: number }>;
  raw_hex?: string;
}
