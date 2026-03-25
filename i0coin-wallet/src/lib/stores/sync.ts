import { writable, derived } from 'svelte/store';
import type { BlockchainInfo, SyncProgressEvent } from '$lib/types';
import { getBlockchainInfo, onSyncProgress } from '$lib/utils/tauri';

export const blockchainStore = writable<BlockchainInfo>({
  blocks: 0,
  best_hash: '',
  difficulty: 0,
  sync_progress: 0,
  chain: '',
  version: '',
});

export const isSynced = derived(blockchainStore, ($bc) => $bc.sync_progress >= 0.9999);

export async function initSyncStore() {
  const info = await getBlockchainInfo();
  blockchainStore.set(info);

  await onSyncProgress((event: SyncProgressEvent) => {
    blockchainStore.update((bc) => ({
      ...bc,
      blocks: event.current,
      sync_progress: event.percent / 100,
    }));
  });
}
