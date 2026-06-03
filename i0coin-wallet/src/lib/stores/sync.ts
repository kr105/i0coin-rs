import { writable, derived } from 'svelte/store';
import type { BlockchainInfo } from '$lib/types';
import { getBlockchainInfo, onSyncProgress, onBlockConnected } from '$lib/utils/tauri';
import type { UnlistenFn } from '@tauri-apps/api/event';

export const blockchainStore = writable<BlockchainInfo>({
  blocks: 0,
  best_hash: '',
  difficulty: 0,
  sync_progress: 0,
  chain: '',
  version: '',
});

export const isSynced = derived(blockchainStore, ($bc) => $bc.sync_progress >= 0.9999);

let unlisteners: UnlistenFn[] = [];

async function refresh() {
  try {
    const info = await getBlockchainInfo();
    blockchainStore.set(info);
  } catch {
    // Backend not ready yet
  }
}

export async function initSyncStore() {
  await refresh();

  unlisteners.push(await onSyncProgress(() => refresh()));
  unlisteners.push(await onBlockConnected(() => refresh()));
}

export function destroySyncStore() {
  for (const fn of unlisteners) fn();
  unlisteners = [];
}
