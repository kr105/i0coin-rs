import { writable } from 'svelte/store';
import type { WalletTx } from '$lib/types';
import { listTransactions } from '$lib/utils/tauri';

export const transactionsStore = writable<WalletTx[]>([]);

export async function initTransactionsStore() {
  const txs = await listTransactions();
  transactionsStore.set(txs);
}

export async function refreshTransactions() {
  const txs = await listTransactions();
  transactionsStore.set(txs);
}
