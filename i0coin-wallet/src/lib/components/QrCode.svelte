<script lang="ts">
  let { value = '' }: { value: string } = $props();
</script>

<div class="qr-placeholder">
  <div class="qr-box">
    <span class="qr-text">QR</span>
  </div>
  <span class="qr-label">{value ? 'i0coin:' + value : 'Generate an address'}</span>
</div>

<style>
  .qr-placeholder { display: flex; flex-direction: column; align-items: center; gap: 8px; }
  .qr-box { width: 180px; height: 180px; border: 2px dashed var(--border); border-radius: 8px; display: flex; align-items: center; justify-content: center; background: var(--bg-secondary); }
  .qr-text { font-size: 32px; color: var(--text-muted); font-weight: 700; }
  .qr-label { font-size: 11px; color: var(--text-muted); font-family: var(--font-mono); word-break: break-all; text-align: center; max-width: 240px; }
</style>
