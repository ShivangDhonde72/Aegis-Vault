document.addEventListener('DOMContentLoaded', function() {
    // Hidden Search Bar
    const searchForm = document.getElementById('search-form');
    if (searchForm) {
        searchForm.addEventListener('submit', function(e) {
            let query = document.getElementById('search-input').value.trim().toLowerCase();
            if (query === 'secret_vault' || query === 'vault') {
                e.preventDefault(); window.location.href = '/secret_vault';
            }
        });
    }

    // 📋 Clipboard Auto-Clear Logic
    const copyButtons = document.querySelectorAll('.copy-btn');
    copyButtons.forEach(btn => {
        btn.addEventListener('click', function() {
            const secretId = this.getAttribute('data-id');
            
            fetch(`/get_secret/${secretId}`)
                .then(response => response.json())
                .then(data => {
                    if(data.secret) {
                        navigator.clipboard.writeText(data.secret).then(() => {
                            let originalText = this.innerText;
                            this.innerText = "✅ Copied (30s)";
                            this.style.background = "#27ae60";
                            
                            // 30 second baad clipboard clear karein aur button reset karein
                            setTimeout(() => {
                                navigator.clipboard.writeText(''); // Clipboard clear
                                this.innerText = originalText;
                                this.style.background = "#3498db";
                            }, 30000);
                        });
                    }
                });
        });
    });
});