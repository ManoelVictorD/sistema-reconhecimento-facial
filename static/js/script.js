document.addEventListener('DOMContentLoaded', function() {
    // Atualizar label do file input
    document.querySelectorAll('.inputfile').forEach(input => {
        const label = input.nextElementSibling;
        const labelText = label.querySelector('span');

        input.addEventListener('change', function() {
            if (this.files.length) {
                labelText.textContent = this.files[0].name;
                label.classList.add('file-selected');
            } else {
                labelText.textContent = 'Selecione um arquivo';
                label.classList.remove('file-selected');
            }
        });
    });

    // Efeito hover nos cards
    document.querySelectorAll('.form-wrapper').forEach(card => {
        card.addEventListener('mouseenter', () => {
            card.style.transform = 'translateY(-2px)';
        });

        card.addEventListener('mouseleave', () => {
            card.style.transform = '';
        });
    });

    // Animação de loading nos botões de submit — só quando o form é válido.
    // (A confirmação de ações críticas fica no atributo onsubmit do form,
    //  para não exibir dois diálogos de confirmação.)
    document.querySelectorAll('form').forEach(form => {
        form.addEventListener('submit', function() {
            const btn = form.querySelector('button[type="submit"].fancy-btn');
            if (btn && form.checkValidity()) {
                // Sem innerHTML (elevacao 16/12): nos DOM via
                // createElement/textContent, nenhum HTML interpretado.
                const loader = document.createElement('span');
                loader.className = 'btn-loader';
                btn.replaceChildren(loader, document.createTextNode(' Processando...'));
                btn.disabled = true;
            }
        });
    });
});
