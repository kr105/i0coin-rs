import { writable } from 'svelte/store';
import type { Balance } from '$lib/types';
import { getBalance } from '$lib/utils/tauri';

const initial: Balance = { confirmed: 0, unconfirmed: 0, immature: 0 };

export const balanceStore = writable<Balance>(initial);

let pollInterval: ReturnType<typeof setInterval> | null = null;

async function refresh() {
  try {
    const balance = await getBalance();
    balanceStore.set(balance);
  } catch {
    // Backend not ready yet
  }
}

export async function initBalanceStore() {
  await refresh();
  if (!pollInterval) {
    pollInterval = setInterval(refresh, 5000);
  }
}
