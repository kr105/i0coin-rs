import { writable, derived } from 'svelte/store';
import type { BlockchainInfo } from '$lib/types';
import { getBlockchainInfo } from '$lib/utils/tauri';

export const blockchainStore = writable<BlockchainInfo>({
  blocks: 0,
  best_hash: '',
  difficulty: 0,
  sync_progress: 0,
  chain: '',
  version: '',
});

export const isSynced = derived(blockchainStore, ($bc) => $bc.sync_progress >= 0.9999);

let pollInterval: ReturnType<typeof setInterval> | null = null;

async function refresh() {
  try {
    const info = await getBlockchainInfo();
    blockchainStore.set(info);
  } catch {
    // Backend not ready yet, retry on next tick
  }
}

export async function initSyncStore() {
  await refresh();
  // Poll every 2 seconds until events are wired
  if (!pollInterval) {
    pollInterval = setInterval(refresh, 2000);
  }
}
