/* AI Digital Footprint Analyzer v2 — Shared UI Utilities */

(function () {
  // Mobile sidebar drawer
  const sidebar = document.getElementById('sidebar');
  const backdrop = document.getElementById('sidebarBackdrop');
  const menuBtn = document.getElementById('menuToggle');

  function closeSidebar() {
    if (sidebar) sidebar.classList.remove('open');
    if (backdrop) backdrop.classList.remove('open');
  }

  if (menuBtn && sidebar && backdrop) {
    menuBtn.addEventListener('click', () => {
      sidebar.classList.toggle('open');
      backdrop.classList.toggle('open');
    });
    backdrop.addEventListener('click', closeSidebar);
  }

  // Auto-dismiss flash toasts after 4.5s
  document.querySelectorAll('.toast[data-auto-dismiss]').forEach((el) => {
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateX(16px)';
      el.style.transition = 'all 0.25s ease';
      setTimeout(() => el.remove(), 260);
    }, 4500);
  });

  // Loading spinner on forms tagged with data-loading
  document.querySelectorAll('form[data-loading]').forEach((form) => {
    form.addEventListener('submit', () => {
      const btn = form.querySelector('button[type="submit"]');
      if (btn && !btn.disabled) {
        btn.disabled = true;
        const label = btn.getAttribute('data-loading-text') || 'Analyzing...';
        btn.innerHTML = `<span class="spinner"></span> ${label}`;
      }
    });
  });

  // Tab switchers
  document.querySelectorAll('[data-tab-group]').forEach((group) => {
    const groupName = group.getAttribute('data-tab-group');
    const buttons = group.querySelectorAll('.tab-btn');
    buttons.forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.getAttribute('data-tab-target');
        buttons.forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        document.querySelectorAll(`[data-tab-panel="${groupName}"]`).forEach((panel) => {
          panel.style.display = panel.getAttribute('data-tab-name') === target ? 'block' : 'none';
        });
      });
    });
  });

  // Expose lightweight toast helper
  window.showToast = function (message, type = 'info') {
    let wrap = document.getElementById('toastContainer');
    if (!wrap) {
      wrap = document.createElement('div');
      wrap.id = 'toastContainer';
      wrap.className = 'toast-container';
      document.body.appendChild(wrap);
    }
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    wrap.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      setTimeout(() => toast.remove(), 250);
    }, 3200);
  };
})();
