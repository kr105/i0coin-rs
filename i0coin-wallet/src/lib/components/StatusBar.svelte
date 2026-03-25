<script lang="ts">
  import { blockchainStore, isSynced } from '$lib/stores/sync';
  import { connectionCount } from '$lib/stores/peers';
  import { miningStore } from '$lib/stores/mining';
  import { formatSyncPercent, formatHashrate } from '$lib/utils/format';
</script>

<footer class="status-bar">
  <div class="status-left">
    {#if !$isSynced}
      <div class="sync-indicator">
        <div class="sync-bar">
          <div class="sync-fill" style="width: {$blockchainStore.sync_progress * 100}%"></div>
        </div>
        <span class="sync-text">
          Syncing {formatSyncPercent($blockchainStore.sync_progress)}
        </span>
      </div>
    {:else}
      <span class="status-synced">Synced</span>
    {/if}
  </div>
  <div class="status-right">
    {#if $miningStore.active}
      <span class="mining-badge">{formatHashrate($miningStore.hashrate)}</span>
    {/if}
    <span class="connections">{$connectionCount} connections</span>
    <span class="block-height">Block {$blockchainStore.blocks.toLocaleString()}</span>
  </div>
</footer>

<style>
  .status-bar {
    height: 28px;
    min-height: 28px;
    background: var(--bg-secondary);
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    font-size: 12px;
    color: var(--text-muted);
  }

  .status-left, .status-right {
    display: flex;
    align-items: center;
    gap: 16px;
  }

  .sync-indicator {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .sync-bar {
    width: 120px;
    height: 4px;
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
    font-weight: 500;
  }

  .status-synced {
    color: var(--success);
    font-weight: 500;
  }

  .mining-badge {
    background: var(--mined);
    color: white;
    padding: 1px 8px;
    border-radius: 3px;
    font-weight: 500;
  }
</style>
