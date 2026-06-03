<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import Sidebar from '$lib/components/Sidebar.svelte';
  import StatusBar from '$lib/components/StatusBar.svelte';
  import { initBalanceStore, destroyBalanceStore } from '$lib/stores/balance';
  import { initTransactionsStore, destroyTransactionsStore } from '$lib/stores/transactions';
  import { initSyncStore, destroySyncStore } from '$lib/stores/sync';
  import { initPeersStore, destroyPeersStore } from '$lib/stores/peers';
  import { initMiningStore, destroyMiningStore } from '$lib/stores/mining';
  import '../app.css';

  let { children } = $props();

  onMount(async () => {
    await Promise.all([
      initBalanceStore(),
      initTransactionsStore(),
      initSyncStore(),
      initPeersStore(),
      initMiningStore(),
    ]);
  });

  onDestroy(() => {
    destroyBalanceStore();
    destroyTransactionsStore();
    destroySyncStore();
    destroyPeersStore();
    destroyMiningStore();
  });
</script>

<div class="app-shell">
  <div class="app-body">
    <Sidebar />
    <main class="content">
      {@render children()}
    </main>
  </div>
  <StatusBar />
</div>

<style>
  .app-shell {
    display: flex;
    flex-direction: column;
    height: 100vh;
    overflow: hidden;
  }

  .app-body {
    display: flex;
    flex: 1;
    overflow: hidden;
  }

  .content {
    flex: 1;
    overflow-y: auto;
    padding: 24px clamp(24px, 3vw, 48px);
  }
</style>
