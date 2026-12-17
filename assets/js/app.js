document.addEventListener('DOMContentLoaded', () => {
  // Mobile sidebar toggle
  const sidebar = document.getElementById('appSidebar');
  const toggleBtn = document.getElementById('sidebarToggle');
  const backdrop = document.getElementById('sidebarBackdrop');

  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener('click', () => {
      sidebar.classList.toggle('show');
      if (backdrop) {
        backdrop.classList.toggle('d-none');
      }
    });
  }

  if (backdrop && sidebar) {
    backdrop.addEventListener('click', () => {
      sidebar.classList.remove('show');
      backdrop.classList.add('d-none');
    });
  }

  // Copy hash buttons
  document.querySelectorAll('[data-copy-text]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const value = btn.getAttribute('data-copy-text') || '';
      if (!value) return;
      try {
        await navigator.clipboard.writeText(value);
        const origHtml = btn.innerHTML;
        btn.innerHTML = '<i class="bi bi-check2"></i> Copied';
        btn.classList.add('text-success');
        setTimeout(() => {
          btn.innerHTML = origHtml;
          btn.classList.remove('text-success');
        }, 1500);
      } catch {
        // Ignore clipboard errors in non-HTTPS contexts
      }
    });
  });
});
