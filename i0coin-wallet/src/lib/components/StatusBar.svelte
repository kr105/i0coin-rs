<script lang="ts">
  import { blockchainStore, isSynced } from '$lib/stores/sync';
  import { connectionCount } from '$lib/stores/peers';
  import { miningStore } from '$lib/stores/mining';
  import { formatSyncPercent, formatHashrate } from '$lib/utils/format';
  import { Wifi, Blocks, Pickaxe, Loader } from 'lucide-svelte';
</script>

<footer class="status-bar">
  <div class="status-left">
    {#if !$isSynced}
      <div class="sync-indicator">
        <Loader size={12} class="spin" />
        <div class="sync-bar">
          <div class="sync-fill" style="width: {$blockchainStore.sync_progress * 100}%"></div>
        </div>
        <span class="sync-text">
          {formatSyncPercent($blockchainStore.sync_progress)}
        </span>
      </div>
    {:else}
      <div class="status-item synced">
        <div class="status-dot"></div>
        <span>Synced</span>
      </div>
    {/if}
  </div>
  <div class="status-right">
    {#if $miningStore.active}
      <div class="status-item mining">
        <Pickaxe size={12} />
        <span>{formatHashrate($miningStore.hashrate)}</span>
      </div>
    {/if}
    <div class="status-item">
      <Wifi size={12} />
      <span>{$connectionCount}</span>
    </div>
    <div class="status-item">
      <Blocks size={12} />
      <span>{$blockchainStore.blocks.toLocaleString()}</span>
    </div>
  </div>
</footer>

<style>
  .status-bar {
    height: 30px;
    min-height: 30px;
    background: var(--bg-secondary);
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    font-size: 11px;
    color: var(--text-muted);
  }

  .status-left, .status-right {
    display: flex;
    align-items: center;
    gap: 16px;
  }

  .status-item {
    display: flex;
    align-items: center;
    gap: 5px;
    font-weight: 500;
  }

  .status-item.synced {
    color: var(--success);
  }

  .status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--success);
  }

  .status-item.mining {
    color: var(--mined);
    background: var(--mined-light);
    padding: 2px 8px;
    border-radius: 4px;
    font-weight: 600;
  }

  .sync-indicator {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .sync-bar {
    width: 100px;
    height: 3px;
    background: var(--bg-active);
    border-radius: 2px;
    overflow: hidden;
  }

  .sync-fill {
    height: 100%;
    background: var(--accent);
    transition: width 0.3s ease;
  }

  .sync-text {
    color: var(--accent);
    font-weight: 600;
  }

  :global(.spin) {
    animation: spin 1.5s linear infinite;
    color: var(--accent);
  }

  @keyframes spin {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
  }
</style>
