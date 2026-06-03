import { writable } from 'svelte/store';
import type { MiningInfo } from '$lib/types';
import { getMiningInfo, onMiningHashrate, onBlockFound, onMiningStatus } from '$lib/utils/tauri';
import type { UnlistenFn } from '@tauri-apps/api/event';

export const miningStore = writable<MiningInfo>({
  active: false,
  hashrate: 0,
  difficulty: 0,
  blocks_found: 0,
});

let unlisteners: UnlistenFn[] = [];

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

  unlisteners.push(await onMiningHashrate(() => refresh()));
  unlisteners.push(await onBlockFound(() => refresh()));
  unlisteners.push(await onMiningStatus(() => refresh()));
}

export function destroyMiningStore() {
  for (const fn of unlisteners) fn();
  unlisteners = [];
}
