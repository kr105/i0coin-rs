import { writable } from 'svelte/store';
import type { WalletTx } from '$lib/types';
import { listTransactions, onTxReceived, onTxConfirmed, onTxDropped, onBlockConnected } from '$lib/utils/tauri';
import type { UnlistenFn } from '@tauri-apps/api/event';

export const transactionsStore = writable<WalletTx[]>([]);

let unlisteners: UnlistenFn[] = [];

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

  unlisteners.push(await onTxReceived(() => refresh()));
  unlisteners.push(await onTxConfirmed(() => refresh()));
  unlisteners.push(await onTxDropped(() => refresh()));
  unlisteners.push(await onBlockConnected(() => refresh()));
}

export function destroyTransactionsStore() {
  for (const fn of unlisteners) fn();
  unlisteners = [];
}

export async function refreshTransactions() {
  await refresh();
}
