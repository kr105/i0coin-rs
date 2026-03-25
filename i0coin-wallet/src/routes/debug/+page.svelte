<script lang="ts">
  import { blockchainStore } from '$lib/stores/sync';
  import { networkInfoStore, peersStore, networkTotalsStore } from '$lib/stores/peers';
  import { getMempoolInfo, executeRpc } from '$lib/utils/tauri';
  import { formatBytes } from '$lib/utils/format';
  import type { MempoolInfo } from '$lib/types';
  import { onMount } from 'svelte';

  let activeTab = $state<'info' | 'console' | 'traffic' | 'peers'>('info');
  let mempoolInfo = $state<MempoolInfo>({ size: 0, bytes: 0 });

  let rpcInput = $state('');
  let rpcHistory = $state<Array<{ command: string; result: string }>>([]);
  let historyIndex = $state(-1);
  let commandHistory = $state<string[]>([]);

  onMount(async () => {
    mempoolInfo = await getMempoolInfo();
  });

  async function handleRpcSubmit() {
    if (!rpcInput.trim()) return;
    const parts = rpcInput.trim().split(/\s+/);
    const method = parts[0];
    let params: unknown = [];
    if (parts.length > 1) {
      try { params = JSON.parse(parts.slice(1).join(' ')); }
      catch { params = parts.slice(1); }
    }
    commandHistory = [rpcInput, ...commandHistory];
    historyIndex = -1;
    try {
      const result = await executeRpc(method, params);
      rpcHistory = [...rpcHistory, { command: rpcInput, result: JSON.stringify(result, null, 2) }];
    } catch (e) {
      rpcHistory = [...rpcHistory, { command: rpcInput, result: `Error: ${e}` }];
    }
    rpcInput = '';
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'ArrowUp' && commandHistory.length > 0) {
      historyIndex = Math.min(historyIndex + 1, commandHistory.length - 1);
      rpcInput = commandHistory[historyIndex];
    } else if (e.key === 'ArrowDown') {
      historyIndex = Math.max(historyIndex - 1, -1);
      rpcInput = historyIndex >= 0 ? commandHistory[historyIndex] : '';
    }
  }
</script>

<div class="debug-view">
  <h1 class="page-title">Debug</h1>

  <div class="tab-bar">
    {#each [
      { id: 'info', label: 'Information' },
      { id: 'console', label: 'Console' },
      { id: 'traffic', label: 'Network Traffic' },
      { id: 'peers', label: 'Peers' },
    ] as tab}
      <button class="tab-btn" class:active={activeTab === tab.id}
        onclick={() => activeTab = tab.id as typeof activeTab}>{tab.label}</button>
    {/each}
  </div>

  <div class="tab-content">
    {#if activeTab === 'info'}
      <div class="info-grid">
        <section>
          <h3 class="info-section-title">General</h3>
          <div class="info-row"><span>Client</span><span>i0coin-rs</span></div>
          <div class="info-row"><span>Version</span><span>{$blockchainStore.version}</span></div>
          <div class="info-row"><span>User Agent</span><span>{$networkInfoStore.subversion}</span></div>
        </section>
        <section>
          <h3 class="info-section-title">Network</h3>
          <div class="info-row"><span>Name</span><span>{$blockchainStore.chain}</span></div>
          <div class="info-row"><span>Connections In</span><span>{$networkInfoStore.connections_in}</span></div>
          <div class="info-row"><span>Connections Out</span><span>{$networkInfoStore.connections_out}</span></div>
        </section>
        <section>
          <h3 class="info-section-title">Blockchain</h3>
          <div class="info-row"><span>Block Count</span><span>{$blockchainStore.blocks.toLocaleString()}</span></div>
          <div class="info-row"><span>Best Block Hash</span><code>{$blockchainStore.best_hash}</code></div>
          <div class="info-row"><span>Difficulty</span><span>{$blockchainStore.difficulty.toLocaleString()}</span></div>
        </section>
        <section>
          <h3 class="info-section-title">Memory Pool</h3>
          <div class="info-row"><span>Transactions</span><span>{mempoolInfo.size}</span></div>
          <div class="info-row"><span>Size</span><span>{formatBytes(mempoolInfo.bytes)}</span></div>
        </section>
      </div>

    {:else if activeTab === 'console'}
      <div class="console">
        <div class="console-output">
          {#each rpcHistory as entry}
            <div class="console-command">&gt; {entry.command}</div>
            <pre class="console-result">{entry.result}</pre>
          {/each}
        </div>
        <div class="console-input-row">
          <span class="console-prompt">&gt;</span>
          <input type="text" class="console-input" placeholder="Enter RPC command..."
            bind:value={rpcInput}
            onkeydown={(e) => { if (e.key === 'Enter') handleRpcSubmit(); else handleKeydown(e); }} />
        </div>
      </div>

    {:else if activeTab === 'traffic'}
      <div class="traffic">
        <div class="traffic-totals">
          <div class="traffic-stat">
            <span class="traffic-label">Total Received</span>
            <span class="traffic-value">{formatBytes($networkTotalsStore.total_bytes_in)}</span>
          </div>
          <div class="traffic-stat">
            <span class="traffic-label">Total Sent</span>
            <span class="traffic-value">{formatBytes($networkTotalsStore.total_bytes_out)}</span>
          </div>
        </div>
        <div class="traffic-chart-placeholder">
          Real-time traffic graph will be added when network_traffic events are wired
        </div>
      </div>

    {:else if activeTab === 'peers'}
      <table class="peers-table">
        <thead>
          <tr>
            <th>Address</th>
            <th>User Agent</th>
            <th>Ping</th>
            <th>Blocks</th>
            <th>Direction</th>
          </tr>
        </thead>
        <tbody>
          {#each $peersStore as peer}
            <tr>
              <td class="mono">{peer.addr}</td>
              <td>{peer.subver}</td>
              <td>{(peer.ping * 1000).toFixed(0)} ms</td>
              <td>{peer.blocks.toLocaleString()}</td>
              <td>{peer.inbound ? 'In' : 'Out'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </div>
</div>

<style>
  .debug-view { max-width: 900px; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0 0 24px; }
  .tab-bar { display: flex; gap: 0; border-bottom: 2px solid var(--border); margin-bottom: 20px; }
  .tab-btn { padding: 8px 20px; border: none; background: none; font-size: 13px; font-weight: 500; color: var(--text-muted); cursor: pointer; border-bottom: 2px solid transparent; margin-bottom: -2px; transition: color 0.15s; }
  .tab-btn:hover { color: var(--text-primary); }
  .tab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }
  .tab-content { min-height: 400px; }
  .info-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
  .info-section-title { font-size: 14px; font-weight: 600; color: var(--text-secondary); margin: 0 0 8px; padding-bottom: 4px; border-bottom: 1px solid var(--border); }
  .info-row { display: flex; justify-content: space-between; padding: 4px 0; font-size: 13px; }
  .info-row span:first-child { color: var(--text-muted); }
  .info-row code { font-size: 11px; word-break: break-all; max-width: 200px; text-align: right; }
  .console { display: flex; flex-direction: column; height: 500px; background: #1e1e1e; border-radius: 8px; overflow: hidden; }
  .console-output { flex: 1; overflow-y: auto; padding: 12px 16px; font-family: var(--font-mono); font-size: 13px; }
  .console-command { color: #8cdafc; margin-top: 8px; }
  .console-result { color: #d4d4d4; margin: 4px 0 0; white-space: pre-wrap; }
  .console-input-row { display: flex; align-items: center; padding: 8px 16px; border-top: 1px solid #333; background: #252525; }
  .console-prompt { color: #8cdafc; font-family: var(--font-mono); margin-right: 8px; }
  .console-input { flex: 1; background: none; border: none; color: #d4d4d4; font-family: var(--font-mono); font-size: 13px; outline: none; }
  .traffic-totals { display: flex; gap: 32px; margin-bottom: 24px; }
  .traffic-stat { display: flex; flex-direction: column; gap: 2px; }
  .traffic-label { font-size: 12px; color: var(--text-muted); }
  .traffic-value { font-size: 20px; font-weight: 600; font-family: var(--font-mono); }
  .traffic-chart-placeholder { height: 300px; background: var(--bg-secondary); border: 1px dashed var(--border); border-radius: 8px; display: flex; align-items: center; justify-content: center; color: var(--text-muted); font-size: 14px; }
  .peers-table { width: 100%; border-collapse: collapse; font-size: 13px; }
  .peers-table th { text-align: left; padding: 8px 12px; border-bottom: 2px solid var(--border); font-size: 12px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; }
  .peers-table td { padding: 8px 12px; border-bottom: 1px solid var(--border); }
  .mono { font-family: var(--font-mono); font-size: 12px; }
</style>
