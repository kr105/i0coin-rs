import { writable } from 'svelte/store';
import type { Balance } from '$lib/types';
import { getBalance, onBalanceChanged } from '$lib/utils/tauri';
import type { UnlistenFn } from '@tauri-apps/api/event';

const initial: Balance = { confirmed: 0, unconfirmed: 0, immature: 0 };

export const balanceStore = writable<Balance>(initial);

let unlisten: UnlistenFn | null = null;

export async function initBalanceStore() {
  try {
    const balance = await getBalance();
    balanceStore.set(balance);
  } catch {
    // Backend not ready yet
  }

  unlisten = await onBalanceChanged((event) => {
    balanceStore.set(event);
  });
}

export function destroyBalanceStore() {
  if (unlisten) {
    unlisten();
    unlisten = null;
  }
}
