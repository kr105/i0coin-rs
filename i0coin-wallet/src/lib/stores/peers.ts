import { writable, derived } from 'svelte/store';
import type { PeerInfo, NetworkInfo, NetworkTotals } from '$lib/types';
import {
  getPeerInfo, getNetworkInfo, getNetworkTotals,
  onPeerConnected, onPeerDisconnected, onNetworkTraffic,
} from '$lib/utils/tauri';
import type { UnlistenFn } from '@tauri-apps/api/event';

export const peersStore = writable<PeerInfo[]>([]);
export const networkInfoStore = writable<NetworkInfo>({
  connections_in: 0,
  connections_out: 0,
  version: '',
  subversion: '',
});
export const networkTotalsStore = writable<NetworkTotals>({
  total_bytes_in: 0,
  total_bytes_out: 0,
});

export const connectionCount = derived(networkInfoStore, ($n) => $n.connections_in + $n.connections_out);

let unlisteners: UnlistenFn[] = [];

async function refresh() {
  try {
    const [peers, info, totals] = await Promise.all([
      getPeerInfo(),
      getNetworkInfo(),
      getNetworkTotals(),
    ]);
    peersStore.set(peers);
    networkInfoStore.set(info);
    networkTotalsStore.set(totals);
  } catch {
    // Backend not ready yet
  }
}

export async function initPeersStore() {
  await refresh();

  unlisteners.push(await onPeerConnected(() => refresh()));
  unlisteners.push(await onPeerDisconnected(() => refresh()));
  unlisteners.push(await onNetworkTraffic((event) => {
    networkTotalsStore.update((t) => ({
      total_bytes_in: t.total_bytes_in + event.bytes_in,
      total_bytes_out: t.total_bytes_out + event.bytes_out,
    }));
  }));
}

export function destroyPeersStore() {
  for (const fn of unlisteners) fn();
  unlisteners = [];
}
