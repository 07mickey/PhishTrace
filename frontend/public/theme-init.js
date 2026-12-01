(function () {
  try {
    var saved = localStorage.getItem('phishtrace_theme');
    if (saved === 'dark' || saved === 'light') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  } catch (e) {
    // Ignore storage access errors
  }
})();
