/* Search and "New" in the bar at the top of the new design (see web/views/design.py) */
(function () {
    const input = document.getElementById('topbarSearch');
    const results = document.getElementById('topbarResults');
    const menu = document.getElementById('topbarNew');
    if (!input) return;

    let timer = null;
    let request = 0;
    let selected = -1;

    function links() {
        return [...results.querySelectorAll('a')];
    }

    function select(index) {
        const all = links();
        selected = all.length ? (index + all.length) % all.length : -1;
        all.forEach((link, i) => link.setAttribute('aria-selected', i === selected));
        if (selected >= 0) all[selected].scrollIntoView({ block: 'nearest' });
    }

    function close() {
        clearTimeout(timer);
        request++;
        results.hidden = true;
        input.setAttribute('aria-expanded', 'false');
        selected = -1;
    }

    function element(tag, className, text) {
        const node = document.createElement(tag);
        node.className = className;
        node.textContent = text;
        return node;
    }

    function show(groups) {
        results.replaceChildren();
        groups.forEach(group => {
            results.appendChild(element('div', 'topbar-results-title', group.title));
            group.items.forEach(item => {
                const link = element('a', 'topbar-result', item.name);
                link.href = item.url;
                link.setAttribute('role', 'option');
                if (item.hint) link.appendChild(element('span', 'topbar-result-hint', item.hint));
                results.appendChild(link);
            });
        });
        if (!groups.length) results.appendChild(element('div', 'topbar-results-empty', 'Nothing found'));
        results.hidden = false;
        input.setAttribute('aria-expanded', 'true');
        select(0);
    }

    async function search() {
        const text = input.value.trim();
        if (text.length < 2) return close();
        const current = ++request;
        try {
            const response = await fetch(`${input.dataset.url}?q=${encodeURIComponent(text)}`);
            // after the session has ended the answer is the login page
            if (!response.ok || response.redirected) throw new Error('no result');
            const groups = await response.json();
            if (current === request) show(groups);
        } catch (e) {
            if (current !== request) return;
            results.replaceChildren(element('div', 'topbar-results-empty', 'Search failed — please reload the page'));
            results.hidden = false;
        }
    }

    input.addEventListener('input', () => {
        clearTimeout(timer);
        timer = setTimeout(search, 200);
    });
    input.addEventListener('focus', () => { if (input.value.trim().length > 1) search(); });
    input.addEventListener('keydown', event => {
        if (event.key === 'Escape') {
            close();
            input.blur();
        } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            select(selected + (event.key === 'ArrowDown' ? 1 : -1));
        } else if (event.key === 'Enter' && !results.hidden && links()[selected]) {
            event.preventDefault();
            links()[selected].click();
        }
    });

    document.addEventListener('keydown', event => {
        if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
        if (event.target.closest('input, textarea, select, [contenteditable]')) return;
        event.preventDefault();
        input.focus();
    });
    document.addEventListener('click', event => {
        if (!event.target.closest('.topbar-search')) close();
        if (menu && !event.target.closest('#topbarNew')) menu.open = false;
    });

    // "New" opens the page with #new: click its own button for a new entry
    function openNew() {
        if (location.hash !== '#new') return;
        history.replaceState(null, '', location.pathname + location.search);
        if (menu) menu.open = false;
        const button = document.querySelector('.page-header-actions button.action-button-primary');
        if (button) button.click();
    }
    window.addEventListener('load', openNew);
    window.addEventListener('hashchange', openNew);
})();
