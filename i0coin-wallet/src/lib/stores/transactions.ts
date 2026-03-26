import { writable } from 'svelte/store';
import type { WalletTx } from '$lib/types';
import { listTransactions } from '$lib/utils/tauri';

export const transactionsStore = writable<WalletTx[]>([]);

let pollInterval: ReturnType<typeof setInterval> | null = null;

async function refresh() {
  try {
    const txs = await listTransactions();
    transactionsStore.set(txs);
  } catch {
    // Backend not ready yet
  }
}

export async function initTransactionsStore() {
  await refresh();
  if (!pollInterval) {
    pollInterval = setInterval(refresh, 10000);
  }
}

export async function refreshTransactions() {
  await refresh();
}
