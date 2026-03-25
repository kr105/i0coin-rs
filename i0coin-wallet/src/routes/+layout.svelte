<script lang="ts">
  import { onMount } from 'svelte';
  import Sidebar from '$lib/components/Sidebar.svelte';
  import StatusBar from '$lib/components/StatusBar.svelte';
  import { initBalanceStore } from '$lib/stores/balance';
  import { initTransactionsStore } from '$lib/stores/transactions';
  import { initSyncStore } from '$lib/stores/sync';
  import { initPeersStore } from '$lib/stores/peers';
  import { initMiningStore } from '$lib/stores/mining';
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
