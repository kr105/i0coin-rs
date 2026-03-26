import { writable } from 'svelte/store';
import type { MiningInfo } from '$lib/types';
import { getMiningInfo } from '$lib/utils/tauri';

export const miningStore = writable<MiningInfo>({
  active: false,
  hashrate: 0,
  difficulty: 0,
  blocks_found: 0,
});

let pollInterval: ReturnType<typeof setInterval> | null = null;

async function refresh() {
  try {
    const info = await getMiningInfo();
    miningStore.set(info);
  } catch {
    // Backend not ready yet
  }
}

export async function initMiningStore() {
  await refresh();
  if (!pollInterval) {
    pollInterval = setInterval(refresh, 3000);
  }
}
