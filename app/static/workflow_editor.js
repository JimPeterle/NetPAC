/* Workflow editor: step picker, side panel, saving. Uses WorkflowGraph and the data in WORKFLOW_PAGE. */

(() => {
    const page = WORKFLOW_PAGE;
    const byId = (id) => document.getElementById(id);
    const panel = byId('wfPanel');
    const nameInput = byId('wfName');
    const descriptionInput = byId('wfDescription');
    const saveButton = byId('wfSave');
    const runButton = byId('wfRun');
    let workflowId = page.workflow.workflow_id;
    let dirty = false;
    let saving = false;
    let leaving = false;
    let changes = 0;
    let messageTimer = null;

    const graph = new WorkflowGraph(byId('wfCanvas'), {
        nodes: page.workflow.nodes,
        edges: page.workflow.edges,
        templates: page.templates,
        editable: page.editable,
        onSelect: showSelection,
        onChange: markDirty,
        onPick: showPicker,
        onMessage: showMessage,
    });

    function showMessage(text, isError = true) {
        const box = byId('wfMessage');
        box.textContent = text;
        box.className = `wf-message ${isError ? 'wf-message-error' : 'wf-message-success'}`;
        box.hidden = false;
        clearTimeout(messageTimer);
        messageTimer = setTimeout(() => { box.hidden = true; }, isError ? 6000 : 2500);
    }

    function markDirty() {
        dirty = true;
        changes += 1;
        updateState();
    }

    function updateState() {
        const steps = Object.keys(graph.nodes).length;
        byId('wfEmpty').hidden = steps > 0;
        if (!page.editable) return;
        byId('wfState').textContent = saving ? 'Saving…' : dirty ? 'Unsaved changes' : workflowId ? 'Saved' : '';
        saveButton.disabled = saving || !dirty;
        runButton.disabled = saving || !steps;
    }

    /* ---------- side panel ---------- */

    function openPanel(title, ...content) {
        const head = wfElement('div', 'wf-panel-head');
        head.appendChild(wfElement('h2', 'wf-panel-title', title));
        const close = wfElement('button', 'wf-panel-close', '×');
        close.type = 'button';
        close.setAttribute('aria-label', 'Close');
        close.addEventListener('click', () => graph.select(null));
        head.appendChild(close);
        const body = wfElement('div', 'wf-panel-body');
        body.append(...content);
        panel.replaceChildren(head, body);
        panel.hidden = false;
    }

    function field(label, input, hint) {
        const group = wfElement('label', 'wf-field');
        group.append(wfElement('span', 'form-label', label), input);
        if (hint) group.appendChild(wfElement('span', 'form-hint', hint));
        return group;
    }

    function choice(name, options, current, onPick) {
        const box = wfElement('div', 'wf-choices');
        options.forEach(([value, label, hint]) => {
            const row = wfElement('label', 'wf-choice');
            const radio = wfElement('input');
            radio.type = 'radio';
            radio.name = name;
            radio.checked = value === current;
            radio.disabled = !page.editable;
            radio.addEventListener('change', () => onPick(value));
            const text = wfElement('span');
            text.append(wfElement('strong', '', label), wfElement('span', 'form-hint', hint));
            row.append(radio, text);
            box.appendChild(row);
        });
        return box;
    }

    function deleteButton(label) {
        const button = wfElement('button', 'action-button action-button-danger', label);
        button.type = 'button';
        button.addEventListener('click', () => graph.removeSelected());
        return button;
    }

    function showSelection(selected) {
        if (!selected) panel.hidden = true;
        else if (selected.kind === 'node') showNode(selected.id);
        else showEdge(selected.id);
    }

    function approvalFields(key) {
        const node = graph.nodes[key];
        const instructions = wfElement('textarea', 'form-input');
        instructions.rows = 4;
        instructions.maxLength = 2000;
        instructions.value = node.instructions;
        instructions.placeholder = 'e.g. Check the backup, then approve the update';
        instructions.disabled = !page.editable;
        instructions.addEventListener('change', () => {
            graph.update(() => { graph.nodes[key].instructions = instructions.value.trim(); });
        });
        const hours = wfElement('input', 'form-input');
        hours.type = 'number';
        hours.min = 0;
        hours.max = 8760;
        hours.value = node.timeout_hours || '';
        hours.placeholder = 'No limit';
        hours.disabled = !page.editable;
        hours.addEventListener('change', () => {
            const value = Math.min(8760, Math.max(0, Math.round(Number(hours.value)) || 0));
            hours.value = value || '';
            graph.update(() => { graph.nodes[key].timeout_hours = value; });
        });
        return [field('Instructions', instructions, 'Shown to the person who decides, also in the notification'),
                field('Time limit in hours', hours, 'Without a decision the step then ends like a rejection. Empty: waits without limit'),
                wfElement('p', 'form-hint', 'Every operator can approve or reject. Connect "Rejected" to steps that should run then; '
                    + 'without such a connection the workflow fails.')];
    }

    function showNode(key) {
        const node = graph.nodes[key];
        const isApproval = node.kind === 'approval';
        const template = page.templates[node.template_id];
        const name = wfElement('input', 'form-input');
        name.value = node.name;
        name.maxLength = 255;
        name.disabled = !page.editable;
        name.addEventListener('change', () => {
            const text = name.value.trim();
            if (text) graph.update(() => { graph.nodes[key].name = text; });
            else name.value = graph.nodes[key].name;
        });

        const select = wfElement('select', 'form-input');
        select.disabled = !page.editable;
        if (!template) select.appendChild(new Option('— deleted, please choose another —', ''));
        [['python', 'Python'], ['ansible', 'Ansible']].forEach(([type, label]) => {
            const group = document.createElement('optgroup');
            group.label = label;
            sortedTemplates(type).forEach(([id, item]) => group.appendChild(new Option(item.name, id)));
            if (group.children.length) select.appendChild(group);
        });
        select.value = template ? String(node.template_id) : '';
        select.addEventListener('change', () => {
            graph.update(() => { graph.nodes[key].template_id = Number(select.value); });
            showNode(key);
        });

        const content = [field('Name', name), ...(isApproval ? approvalFields(key) : [field('Template', select)])];
        if (template && !isApproval) {
            const info = wfElement('div', 'wf-info');
            info.append(wfElement('span', '', template.type === 'python' ? 'Script' : 'Playbook'), wfElement('code', '', template.file),
                        wfElement('span', '', 'Target'), wfElement('span', '', template.target || '–'));
            content.push(info);
        }
        const inputs = graph.inputs(key).length;
        if (inputs > 1) {
            content.push(wfElement('div', 'form-label', `Run this step if (${inputs} connections)`),
                         choice('wfRunIf', [
                             ['any', 'One connection matches', 'e.g. a rollback after any failed step'],
                             ['all', 'All connections match', 'e.g. a check after all updates succeeded'],
                         ], node.run_if, (value) => graph.update(() => { graph.nodes[key].run_if = value; })),
                         wfElement('p', 'form-hint', 'In both cases the step waits until all steps before it have ended.'));
        }
        if (page.editable) content.push(deleteButton('Delete step'));
        openPanel(isApproval ? 'Approval' : 'Step', ...content);
    }

    function showEdge(id) {
        const edge = graph.findEdge(id);
        const path = wfElement('p', 'wf-edge-path', `${graph.nodes[edge.from].name} → ${graph.nodes[edge.to].name}`);
        const options = graph.nodes[edge.from].kind === 'approval' ? [
            ['success', 'Approved', 'The step before was approved'],
            ['failure', 'Rejected', 'It was rejected or nobody decided in time'],
            ['always', 'Always', 'No matter what was decided'],
        ] : [
            ['success', 'On success', 'The step before completed'],
            ['failure', 'On failure', 'It failed, timed out or was cancelled'],
            ['always', 'Always', 'No matter how it ended'],
        ];
        openPanel('Connection', path,
                  choice('wfOn', options, edge.on, (value) => graph.update(() => { graph.findEdge(id).on = value; })),
                  deleteButton('Delete connection'));
    }

    /* ---------- step picker ---------- */

    function sortedTemplates(type) {
        return Object.entries(page.templates).filter(([, item]) => item.type === type)
            .sort(([, a], [, b]) => a.name.localeCompare(b.name));
    }

    const APPROVAL_HINT = 'Wait until a person approves or rejects';

    function pickerItem(type, name, hint, onPick) {
        const button = wfElement('button', 'wf-picker-item');
        button.type = 'button';
        const icon = wfElement('span', `wf-icon wf-icon-${type}`);
        icon.appendChild(wfIcon(type, 22));
        const words = wfElement('span', 'wf-picker-text');
        words.append(wfElement('strong', '', name), wfElement('span', 'form-hint', hint));
        button.append(icon, words);
        button.addEventListener('click', onPick);
        return button;
    }

    function showPicker(position) {
        graph.selected = null;
        graph.render();
        const search = wfElement('input', 'form-input');
        search.type = 'search';
        search.placeholder = 'Search steps…';
        search.setAttribute('aria-label', 'Search steps');
        const list = wfElement('div', 'wf-picker');
        const fill = () => {
            const text = search.value.trim().toLowerCase();
            const entries = [];
            [['python', 'Python'], ['ansible', 'Ansible']].forEach(([type, label]) => {
                const found = sortedTemplates(type).filter(([, item]) =>
                    `${item.name} ${item.file} ${item.target} ${item.description}`.toLowerCase().includes(text));
                if (found.length) entries.push(wfElement('div', 'wf-picker-group', label));
                found.forEach(([id, item]) => {
                    entries.push(pickerItem(type, item.name, item.description || [item.file, item.target].filter(Boolean).join(' · '),
                                            () => graph.addNode(Number(id), position)));
                });
            });
            if (!entries.length) {
                entries.push(wfElement('p', 'form-hint', Object.keys(page.templates).length
                    ? 'No template found' : 'There are no templates yet. Create one under Templates first.'));
            }
            if (`approval ${APPROVAL_HINT}`.toLowerCase().includes(text)) {
                entries.push(wfElement('div', 'wf-picker-group', 'Control'),
                             pickerItem('approval', 'Approval', APPROVAL_HINT, () => graph.addNode(null, position)));
            }
            list.replaceChildren(...entries);
        };
        search.addEventListener('input', fill);
        search.addEventListener('keydown', (event) => {
            const first = list.querySelector('button');
            if (event.key === 'Enter' && first) first.click();
        });
        fill();
        const title = position && position.from ? `${wfConditions(graph.nodes[position.from])[position.on]}: add step` : 'Add step';
        openPanel(title, search, list);
        search.focus();
    }

    /* ---------- saving ---------- */

    async function save() {
        if (saving) return false;
        if (!nameInput.value.trim()) {
            showMessage('The workflow needs a name');
            nameInput.focus();
            return false;
        }
        const savedChanges = changes;
        saving = true;
        updateState();
        try {
            const response = await fetch(workflowId ? `/workflows/${workflowId}/save` : '/workflows/create', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRFToken': page.csrf },
                body: JSON.stringify({
                    name: nameInput.value,
                    description: descriptionInput.value,
                    nodes: Object.entries(graph.nodes).map(([key, node]) => ({ key, ...node })),
                    edges: graph.edges,
                }),
            });
            const isJson = (response.headers.get('Content-Type') || '').includes('application/json');
            if (!isJson) throw new Error('Not saved — please log in again in another tab and retry');
            const answer = await response.json();
            if (!answer.success) throw new Error(answer.message || 'The workflow could not be saved');
            if (!workflowId) {
                workflowId = answer.workflow_id;
                history.replaceState(null, '', `/workflows/${workflowId}`);
            }
            // changes made while saving stay unsaved
            dirty = changes !== savedChanges;
            showMessage('Saved', false);
            return true;
        } catch (error) {
            showMessage(error instanceof TypeError ? 'NetPAC is not reachable, the workflow was not saved' : error.message);
            return false;
        } finally {
            saving = false;
            updateState();
        }
    }

    async function run() {
        if (dirty && !await save()) return;
        if (dirty || !workflowId) return;
        leaving = true;
        const form = byId('wfLaunchForm');
        form.action = `/workflows/${workflowId}/launch`;
        form.submit();
    }

    if (page.editable) {
        byId('wfAdd').addEventListener('click', () => showPicker(null));
        byId('wfAddFirst').addEventListener('click', () => showPicker(null));
        saveButton.addEventListener('click', save);
        runButton.addEventListener('click', run);
        [nameInput, descriptionInput].forEach((input) => input.addEventListener('input', markDirty));
        window.addEventListener('beforeunload', (event) => {
            if (dirty && !leaving) event.preventDefault();
        });
        document.addEventListener('keydown', (event) => {
            const typing = event.target.closest && event.target.closest('input, textarea, select');
            const key = event.key.toLowerCase();
            if ((event.ctrlKey || event.metaKey) && key === 's') {
                event.preventDefault();
                // takes over a name that is still being typed in the panel
                if (document.activeElement && panel.contains(document.activeElement)) document.activeElement.blur();
                if (dirty) save();
            } else if (!typing && (event.ctrlKey || event.metaKey) && key === 'z') {
                event.preventDefault();
                if (event.shiftKey) graph.redo();
                else graph.undo();
            } else if (!typing && (event.key === 'Delete' || event.key === 'Backspace') && graph.selected) {
                event.preventDefault();
                graph.removeSelected();
            }
        });
    }
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && !panel.hidden) graph.select(null);
    });
    updateState();
    if (page.editable && !workflowId) nameInput.focus();
})();
