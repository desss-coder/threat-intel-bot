/* ===================================================
   Main Application JavaScript
   Designed & Developed by Desmond
   =================================================== */

document.addEventListener('DOMContentLoaded', function() {
    initSidebarToggle();
    initToastNotifications();
});

// Sidebar Toggle
function initSidebarToggle() {
    const toggleBtn = document.getElementById('sidebar-toggle');
    const sidebar = document.getElementById('sidebar');
    const mainContent = document.getElementById('main-content');

    if (toggleBtn) {
        toggleBtn.addEventListener('click', () => {
            sidebar.classList.toggle('collapsed');
            mainContent.classList.toggle('expanded');
        });
    }
}

// Toast Notification System
function initToastNotifications() {
    // Auto-dismiss alerts after 5 seconds
    const alerts = document.querySelectorAll('.alert');
    alerts.forEach(alert => {
        setTimeout(() => {
            if (alert.parentNode) {
                alert.classList.add('animate__fadeOut');
                setTimeout(() => alert.remove(), 500);
            }
        }, 5000);
    });
}

// Show Toast Notification
function showToast(title, message, type) {
    Swal.fire({
        title: title,
        text: message,
        icon: type || 'info',
        toast: true,
        position: 'top-end',
        showConfirmButton: false,
        timer: 3000,
        timerProgressBar: true,
    });
}

// Format Date
function formatDate(dateStr) {
    if (!dateStr) return 'N/A';
    const date = new Date(dateStr);
    return date.toLocaleDateString('en-US', {
        year: 'numeric', month: 'short', day: 'numeric',
        hour: '2-digit', minute: '2-digit'
    });
}

// Get Risk Color
function getRiskColor(score) {
    if (score <= 20) return '#28a745';
    if (score <= 50) return '#ffc107';
    if (score <= 80) return '#fd7e14';
    return '#dc3545';
}

// Get Risk Level
function getRiskLevel(score) {
    if (score <= 20) return 'Low';
    if (score <= 50) return 'Medium';
    if (score <= 80) return 'High';
    return 'Critical';
}

// Draw Risk Gauge
function drawRiskGauge(canvasId, score) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const width = canvas.width;
    const height = canvas.height;
    const centerX = width / 2;
    const centerY = height - 20;
    const radius = Math.min(width, height) * 0.45;

    ctx.clearRect(0, 0, width, height);

    // Background arc
    ctx.beginPath();
    ctx.arc(centerX, centerY, radius, Math.PI * 0.75, Math.PI * 0.25, true);
    ctx.lineWidth = 25;
    ctx.strokeStyle = '#333';
    ctx.stroke();

    // Colored segments
    const segments = [
        { start: 0.75, end: 1.0, color: '#28a745' },
        { start: 0.5, end: 0.75, color: '#ffc107' },
        { start: 0.25, end: 0.5, color: '#fd7e14' },
        { start: 0.0, end: 0.25, color: '#dc3545' }
    ];

    segments.forEach(seg => {
        ctx.beginPath();
        ctx.arc(centerX, centerY, radius, Math.PI * seg.start, Math.PI * seg.end, true);
        ctx.lineWidth = 25;
        ctx.strokeStyle = seg.color;
        ctx.stroke();
    });

    // Needle
    const angle = Math.PI * (0.75 - (score / 100) * 0.5);
    const needleLength = radius - 30;
    const needleX = centerX + needleLength * Math.cos(angle);
    const needleY = centerY + needleLength * Math.sin(angle);

    ctx.beginPath();
    ctx.moveTo(centerX, centerY);
    ctx.lineTo(needleX, needleY);
    ctx.lineWidth = 4;
    ctx.strokeStyle = '#fff';
    ctx.stroke();

    // Center circle
    ctx.beginPath();
    ctx.arc(centerX, centerY, 6, 0, Math.PI * 2);
    ctx.fillStyle = '#fff';
    ctx.fill();

    // Labels
    ctx.font = '11px Arial';
    ctx.fillStyle = '#28a745';
    ctx.fillText('0', centerX - radius - 20, centerY + 5);
    ctx.fillStyle = '#ffc107';
    ctx.fillText('25', centerX - radius * 0.7 - 10, centerY - radius * 0.7 - 10);
    ctx.fillStyle = '#fd7e14';
    ctx.fillText('50', centerX + 5, centerY - radius - 10);
    ctx.fillStyle = '#dc3545';
    ctx.fillText('75', centerX + radius * 0.7 + 10, centerY - radius * 0.7 - 10);
    ctx.fillStyle = '#ff4444';
    ctx.fillText('100', centerX + radius + 15, centerY + 5);
}
