<script lang="ts">
  import qrcode from 'qrcode-generator';

  let { value = '' }: { value: string } = $props();

  const qrSvg = $derived.by(() => {
    if (!value) return '';
    const qr = qrcode(0, 'M');
    qr.addData(`i0coin:${value}`);
    qr.make();
    return qr.createSvgTag({ scalable: true, margin: 0 });
  });
</script>

<div class="qr-container">
  {#if qrSvg}
    <div class="qr-frame">
      <div class="qr-svg">
        {@html qrSvg}
      </div>
    </div>
    <span class="qr-uri">i0coin:{value}</span>
  {:else}
    <div class="qr-frame qr-empty">
      <span class="qr-placeholder-text">Generate an address to see QR code</span>
    </div>
  {/if}
</div>

<style>
  .qr-container {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
  }

  .qr-frame {
    width: 200px;
    height: 200px;
    padding: 16px;
    background: white;
    border: 1px solid var(--border);
    border-radius: var(--radius-lg, 12px);
    box-shadow: var(--shadow-sm, 0 1px 2px rgba(0,0,0,0.05));
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .qr-svg {
    width: 100%;
    height: 100%;
  }

  .qr-svg :global(svg) {
    width: 100%;
    height: 100%;
  }

  .qr-empty {
    background: var(--bg-secondary, #f8fafc);
    border-style: dashed;
  }

  .qr-placeholder-text {
    font-size: 12px;
    color: var(--text-muted);
    text-align: center;
    line-height: 1.4;
  }

  .qr-uri {
    font-size: 10px;
    color: var(--text-muted);
    font-family: var(--font-mono);
    word-break: break-all;
    text-align: center;
    max-width: 220px;
  }
</style>
