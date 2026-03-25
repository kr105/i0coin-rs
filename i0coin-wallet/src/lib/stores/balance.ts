import { writable } from 'svelte/store';
import type { Balance } from '$lib/types';
import { getBalance, onBalanceChanged } from '$lib/utils/tauri';

const initial: Balance = { confirmed: 0, unconfirmed: 0, immature: 0 };

export const balanceStore = writable<Balance>(initial);

export async function initBalanceStore() {
  const balance = await getBalance();
  balanceStore.set(balance);

  await onBalanceChanged((event) => {
    balanceStore.set({
      confirmed: event.confirmed,
      unconfirmed: event.unconfirmed,
      immature: event.immature,
    });
  });
}
