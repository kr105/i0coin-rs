import { writable } from 'svelte/store';
import type { MiningInfo } from '$lib/types';
import { getMiningInfo, onMiningHashrate, onBlockFound } from '$lib/utils/tauri';

export const miningStore = writable<MiningInfo>({
  active: false,
  hashrate: 0,
  difficulty: 0,
  blocks_found: 0,
});

export async function initMiningStore() {
  const info = await getMiningInfo();
  miningStore.set(info);

  await onMiningHashrate((event) => {
    miningStore.update((m) => ({ ...m, hashrate: event.hashrate }));
  });

  await onBlockFound(() => {
    miningStore.update((m) => ({ ...m, blocks_found: m.blocks_found + 1 }));
  });
}
