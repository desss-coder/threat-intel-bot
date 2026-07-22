/* ===================================================
   Login Page JavaScript - Cyber Grid & Particles
   Designed & Developed by Desmond
   =================================================== */

document.addEventListener('DOMContentLoaded', function() {
    initCyberGrid();
    initParticles();
});

function initCyberGrid() {
    const canvas = document.getElementById('cyber-grid');
    const ctx = canvas.getContext('2d');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;

    const gridSpacing = 40;
    const lineWidth = 0.5;
    let time = 0;

    function drawGrid() {
        ctx.clearRect(0, 0, canvas.width, canvas.height);

        // Horizontal lines
        for (let y = 0; y < canvas.height; y += gridSpacing) {
            ctx.beginPath();
            ctx.strokeStyle = `rgba(13,110,253,${0.03 + Math.sin(time + y * 0.01) * 0.02})`;
            ctx.lineWidth = lineWidth;
            ctx.moveTo(0, y);
            ctx.lineTo(canvas.width, y);
            ctx.stroke();
        }

        // Vertical lines
        for (let x = 0; x < canvas.width; x += gridSpacing) {
            ctx.beginPath();
            ctx.strokeStyle = `rgba(13,110,253,${0.03 + Math.sin(time + x * 0.01) * 0.02})`;
            ctx.lineWidth = lineWidth;
            ctx.moveTo(x, 0);
            ctx.lineTo(x, canvas.height);
            ctx.stroke();
        }

        // Glowing intersections
        for (let x = 0; x < canvas.width; x += gridSpacing * 5) {
            for (let y = 0; y < canvas.height; y += gridSpacing * 5) {
                const brightness = Math.sin(time * 0.5 + x * 0.01 + y * 0.01) * 0.5 + 0.5;
                ctx.beginPath();
                ctx.arc(x, y, 1, 0, Math.PI * 2);
                ctx.fillStyle = `rgba(13,110,253,${0.1 * brightness})`;
                ctx.fill();
            }
        }

        time += 0.02;
        requestAnimationFrame(drawGrid);
    }

    drawGrid();
    window.addEventListener('resize', () => {
        canvas.width = window.innerWidth;
        canvas.height = window.innerHeight;
    });
}

function initParticles() {
    const container = document.getElementById('particles');
    const numParticles = 30;

    for (let i = 0; i < numParticles; i++) {
        const particle = document.createElement('div');
        particle.className = 'particle';
        particle.style.left = Math.random() * 100 + '%';
        particle.style.animationDuration = (10 + Math.random() * 20) + 's';
        particle.style.animationDelay = Math.random() * 15 + 's';
        particle.style.width = (2 + Math.random() * 4) + 'px';
        particle.style.height = particle.style.width;

        const colors = ['rgba(13,110,253,0.6)', 'rgba(102,16,242,0.5)', 'rgba(23,162,184,0.4)', 'rgba(40,167,69,0.3)'];
        particle.style.background = colors[Math.floor(Math.random() * colors.length)];

        container.appendChild(particle);
    }
}
