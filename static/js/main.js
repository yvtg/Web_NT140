// Auto-hide flash messages
document.addEventListener('DOMContentLoaded', () => {
    setTimeout(() => {
        const flashes = document.querySelectorAll('.flash');
        flashes.forEach(flash => {
            flash.style.opacity = '0';
            setTimeout(() => flash.remove(), 300);
        });
    }, 3000);

    // Auto-replace file upload text
    const fileInput = document.getElementById('file-input');
    if (fileInput) {
        fileInput.addEventListener('change', function () {
            if (this.files && this.files[0]) {
                this.form.submit();
            }
        });
    }
});
