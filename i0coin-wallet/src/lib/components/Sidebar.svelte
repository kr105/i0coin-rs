<script lang="ts">
  import { page } from '$app/stores';

  const navItems = [
    { path: '/overview', label: 'Overview' },
    { path: '/send', label: 'Send' },
    { path: '/receive', label: 'Receive' },
    { path: '/transactions', label: 'Transactions' },
    { path: '/debug', label: 'Debug' },
  ];
</script>

<nav class="sidebar">
  <div class="sidebar-header">
    <span class="logo-text">i0coin</span>
  </div>
  <ul class="nav-list">
    {#each navItems as item}
      <li>
        <a
          href={item.path}
          class="nav-item"
          class:active={$page.url.pathname === item.path}
        >
          <span class="nav-label">{item.label}</span>
        </a>
      </li>
    {/each}
  </ul>
</nav>

<style>
  .sidebar {
    width: 200px;
    min-width: 200px;
    height: 100%;
    background: var(--bg-sidebar);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    padding-top: 8px;
  }

  .sidebar-header {
    padding: 16px 20px 24px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 8px;
  }

  .logo-text {
    font-size: 20px;
    font-weight: 700;
    color: var(--text-primary);
    letter-spacing: -0.5px;
  }

  .nav-list {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .nav-item {
    display: block;
    padding: 10px 20px;
    color: var(--text-secondary);
    text-decoration: none;
    font-size: 14px;
    font-weight: 500;
    transition: background 0.1s, color 0.1s;
  }

  .nav-item:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .nav-item.active {
    background: var(--bg-active);
    color: var(--accent);
    font-weight: 600;
  }
</style>
