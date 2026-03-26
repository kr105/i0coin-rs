import { writable, derived } from 'svelte/store';
import type { PeerInfo, NetworkInfo, NetworkTotals } from '$lib/types';
import { getPeerInfo, getNetworkInfo, getNetworkTotals } from '$lib/utils/tauri';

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

let pollInterval: ReturnType<typeof setInterval> | null = null;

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
  if (!pollInterval) {
    pollInterval = setInterval(refresh, 5000);
  }
}
