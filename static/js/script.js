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

    // Confirmação de ações críticas (form[data-confirm]): handler inline
    // é bloqueado pela CSP script-src 'self' — ligação via addEventListener
    // (ESP-04 18/12). Registrado ANTES do loading: cancelar impede o envio
    // e a animação (stopImmediatePropagation).
    document.querySelectorAll('form[data-confirm]').forEach(form => {
        form.addEventListener('submit', function(event) {
            if (!window.confirm(form.dataset.confirm)) {
                event.preventDefault();
                event.stopImmediatePropagation();
            }
        });
    });

    // Animação de loading nos botões de submit — só quando o form é válido.
    document.querySelectorAll('form').forEach(form => {
        form.addEventListener('submit', function() {
            const btn = form.querySelector('button[type="submit"].fancy-btn');
            if (btn && form.checkValidity()) {
                // Estado carregando (A95): aria-busy no form, status
                // anunciado para leitor de tela e botao travado contra
                // envio duplo. Sem innerHTML (elevacao 16/12): nos DOM
                // via createElement/textContent, nenhum HTML interpretado.
                form.setAttribute('aria-busy', 'true');
                const loader = document.createElement('span');
                loader.className = 'btn-loader';
                loader.setAttribute('aria-hidden', 'true');
                btn.replaceChildren(loader, document.createTextNode(' Carregando...'));
                btn.disabled = true;
                const status = document.createElement('span');
                status.className = 'loading-status';
                status.setAttribute('role', 'status');
                status.textContent = 'Carregando, aguarde...';
                form.appendChild(status);
            }
        });
    });
});
