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
  let consoleOutput = $state<HTMLDivElement>();

  function scrollToBottom() {
    requestAnimationFrame(() => {
      if (consoleOutput) consoleOutput.scrollTop = consoleOutput.scrollHeight;
    });
  }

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
      const formatted = typeof result === 'string' ? result : JSON.stringify(result, null, 2);
      rpcHistory = [...rpcHistory, { command: rpcInput, result: formatted }];
    } catch (e) {
      rpcHistory = [...rpcHistory, { command: rpcInput, result: `Error: ${e}` }];
    }
    rpcInput = '';
    scrollToBottom();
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
        <section class="info-card">
          <h3 class="info-section-title">General</h3>
          <div class="info-row"><span>Client</span><span>i0coin-rs</span></div>
          <div class="info-row"><span>Version</span><span>{$blockchainStore.version}</span></div>
          <div class="info-row"><span>User Agent</span><span>{$networkInfoStore.subversion}</span></div>
        </section>
        <section class="info-card">
          <h3 class="info-section-title">Network</h3>
          <div class="info-row"><span>Name</span><span>{$blockchainStore.chain}</span></div>
          <div class="info-row"><span>Connections In</span><span>{$networkInfoStore.connections_in}</span></div>
          <div class="info-row"><span>Connections Out</span><span>{$networkInfoStore.connections_out}</span></div>
        </section>
        <section class="info-card">
          <h3 class="info-section-title">Blockchain</h3>
          <div class="info-row"><span>Block Count</span><span>{$blockchainStore.blocks.toLocaleString()}</span></div>
          <div class="info-row"><span>Best Block Hash</span><code>{$blockchainStore.best_hash}</code></div>
          <div class="info-row"><span>Difficulty</span><span>{$blockchainStore.difficulty.toLocaleString()}</span></div>
        </section>
        <section class="info-card">
          <h3 class="info-section-title">Memory Pool</h3>
          <div class="info-row"><span>Transactions</span><span>{mempoolInfo.size}</span></div>
          <div class="info-row"><span>Size</span><span>{formatBytes(mempoolInfo.bytes)}</span></div>
        </section>
      </div>

    {:else if activeTab === 'console'}
      <div class="console">
        <div class="console-output" bind:this={consoleOutput}>
          {#each rpcHistory as entry}
            <div class="console-command"><span class="console-prompt-inline">$</span> {entry.command}</div>
            <pre class="console-result">{entry.result}</pre>
          {/each}
        </div>
        <div class="console-input-row">
          <span class="console-prompt">$</span>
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
          <div class="placeholder-inner">
            <span class="placeholder-title">No data yet</span>
            <span class="placeholder-hint">Real-time traffic graph will appear once network_traffic events are wired</span>
          </div>
        </div>
      </div>

    {:else if activeTab === 'peers'}
      <div class="peers-table-wrapper">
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
      </div>
    {/if}
  </div>
</div>

<style>
  .debug-view { width: 100%; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0 0 24px; }
  .tab-bar {
    display: flex;
    gap: 4px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
    padding-bottom: 0;
  }
  .tab-btn {
    padding: 7px 16px;
    border: none;
    background: none;
    font-size: 13px;
    font-weight: 500;
    color: var(--text-muted);
    cursor: pointer;
    border-radius: var(--radius-sm) var(--radius-sm) 0 0;
    border-bottom: 2px solid transparent;
    margin-bottom: -1px;
    transition: color 0.15s, background 0.15s;
  }
  .tab-btn:hover { color: var(--text-primary); background: var(--bg-secondary); }
  .tab-btn.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
    background: var(--accent-light);
    font-weight: 600;
  }
  .tab-content {}
  .info-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .info-card {
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 16px;
    box-shadow: var(--shadow-sm);
  }
  .info-section-title { font-size: 13px; font-weight: 700; color: var(--text-secondary); margin: 0 0 12px; padding-bottom: 8px; border-bottom: 1px solid var(--border); text-transform: uppercase; letter-spacing: 0.5px; }
  .info-row { display: flex; justify-content: space-between; padding: 5px 0; font-size: 13px; }
  .info-row span:first-child { color: var(--text-muted); }
  .info-row code { font-size: 11px; word-break: break-all; text-align: right; font-family: var(--font-mono); flex-shrink: 1; min-width: 0; }
  .console {
    display: flex;
    flex-direction: column;
    height: calc(100vh - 200px);
    background: #141414;
    border-radius: var(--radius-lg);
    overflow: hidden;
    box-shadow: var(--shadow-md);
    border: 1px solid #2a2a2a;
  }
  .console-output { flex: 1; overflow-y: auto; padding: 16px; font-family: var(--font-mono); font-size: 13px; line-height: 1.5; user-select: text; -webkit-user-select: text; }
  .console-command { color: #7ec8e3; margin-top: 10px; display: flex; align-items: center; gap: 6px; }
  .console-prompt-inline { color: #4ec9b0; font-weight: 700; }
  .console-result { color: #c8c8c8; margin: 4px 0 0; white-space: pre-wrap; padding-left: 16px; border-left: 2px solid #2a2a2a; }
  .console-input-row {
    display: flex;
    align-items: center;
    padding: 10px 16px;
    border-top: 1px solid #2a2a2a;
    background: #1a1a1a;
    gap: 10px;
  }
  .console-prompt { color: #4ec9b0; font-family: var(--font-mono); font-size: 14px; font-weight: 700; flex-shrink: 0; }
  .console-input { flex: 1; background: none; border: none; color: #e0e0e0; font-family: var(--font-mono); font-size: 13px; outline: none; }
  .console-input::placeholder { color: #555; }
  .traffic-totals { display: flex; gap: 32px; margin-bottom: 24px; }
  .traffic-stat { display: flex; flex-direction: column; gap: 2px; }
  .traffic-label { font-size: 12px; color: var(--text-muted); }
  .traffic-value { font-size: 20px; font-weight: 600; font-family: var(--font-mono); }
  .traffic-chart-placeholder {
    height: 300px;
    background: var(--bg-secondary);
    border: 1px dashed var(--border);
    border-radius: var(--radius-lg);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .placeholder-inner { display: flex; flex-direction: column; align-items: center; gap: 8px; }
  .placeholder-title { font-size: 15px; font-weight: 600; color: var(--text-secondary); }
  .placeholder-hint { font-size: 12px; color: var(--text-muted); max-width: 340px; text-align: center; }
  .peers-table-wrapper {
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
    box-shadow: var(--shadow-sm);
  }
  .peers-table { width: 100%; border-collapse: collapse; font-size: 13px; }
  .peers-table th {
    text-align: left;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    font-size: 11px;
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    background: var(--bg-secondary);
  }
  .peers-table td { padding: 10px 14px; border-bottom: 1px solid var(--border-light); }
  .peers-table tbody tr:last-child td { border-bottom: none; }
  .peers-table tbody tr { transition: background 0.1s; }
  .peers-table tbody tr:hover { background: var(--bg-secondary); }
  .mono { font-family: var(--font-mono); font-size: 12px; }
</style>
