<script lang="ts">
  import { page } from '$app/stores';
  import { LayoutDashboard, ArrowUpRight, ArrowDownLeft, List, Terminal } from 'lucide-svelte';

  const navItems = [
    { path: '/overview', label: 'Overview', icon: LayoutDashboard },
    { path: '/send', label: 'Send', icon: ArrowUpRight },
    { path: '/receive', label: 'Receive', icon: ArrowDownLeft },
    { path: '/transactions', label: 'Transactions', icon: List },
    { path: '/debug', label: 'Debug', icon: Terminal },
  ];
</script>

<nav class="sidebar">
  <div class="sidebar-header">
    <div class="logo">
      <div class="logo-icon">i0</div>
      <div class="logo-details">
        <span class="logo-text">i0coin</span>
        <span class="logo-sub">Wallet</span>
      </div>
    </div>
  </div>
  <ul class="nav-list">
    {#each navItems as item}
      <li>
        <a
          href={item.path}
          class="nav-item"
          class:active={$page.url.pathname === item.path}
        >
          {#if $page.url.pathname === item.path}
            <div class="active-indicator"></div>
          {/if}
          <svelte:component this={item.icon} size={18} strokeWidth={2} />
          <span class="nav-label">{item.label}</span>
        </a>
      </li>
    {/each}
  </ul>
  <div class="sidebar-footer">
    <span class="version">v0.1.0</span>
  </div>
</nav>

<style>
  .sidebar {
    width: 220px;
    min-width: 220px;
    height: 100%;
    background: #1a1a1a;
    border-right: 1px solid #2a2a2a;
    display: flex;
    flex-direction: column;
  }

  .sidebar-header {
    padding: 20px 20px 20px;
  }

  .logo {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .logo-icon {
    width: 36px;
    height: 36px;
    background: linear-gradient(145deg, #d4a800, #c6960c);
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    color: #1a1a1a;
    font-weight: 800;
    font-size: 12px;
    letter-spacing: -0.5px;
    box-shadow: 0 2px 8px rgba(198, 150, 12, 0.3);
  }

  .logo-details {
    display: flex;
    flex-direction: column;
    gap: 0;
  }

  .logo-text {
    font-size: 16px;
    font-weight: 700;
    color: #ffffff;
    letter-spacing: -0.3px;
    line-height: 1.2;
  }

  .logo-sub {
    font-size: 11px;
    color: #666;
    font-weight: 500;
    letter-spacing: 0.5px;
    text-transform: uppercase;
  }

  .nav-list {
    list-style: none;
    margin: 0;
    padding: 8px 12px;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .nav-item {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 12px;
    color: #999;
    text-decoration: none;
    font-size: 13px;
    font-weight: 500;
    border-radius: var(--radius-sm);
    position: relative;
    transition: all 0.15s ease;
  }

  .nav-item:hover {
    background: #252525;
    color: #ddd;
  }

  .nav-item.active {
    background: rgba(198, 150, 12, 0.12);
    color: #d4a800;
    font-weight: 600;
  }

  .active-indicator {
    position: absolute;
    left: 0;
    top: 50%;
    transform: translateY(-50%);
    width: 3px;
    height: 20px;
    background: #d4a800;
    border-radius: 0 3px 3px 0;
  }

  .sidebar-footer {
    padding: 12px 20px;
    border-top: 1px solid #2a2a2a;
  }

  .version {
    font-size: 11px;
    color: #555;
    font-family: var(--font-mono);
  }
</style>
