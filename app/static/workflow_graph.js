/* Workflow graph: draws the steps as tiles with curved connections, for the editor and the live view of a run.

   new WorkflowGraph(element, { nodes, edges, templates, editable, onSelect, onChange, onPick, onMessage })
   nodes: { key: { name, kind, template_id, instructions, timeout_hours, run_if, x, y } }, kind = template | approval,
   edges: [{ from, to, on }], on = success | failure | always */

const WF_TILE = 100;
const WF_GRID = 20;
const WF_COLUMN = 220;
const WF_ROW = 180;
const WF_PORTS = { always: 22, success: 50, failure: 78 };
const WF_CONDITIONS = { success: 'On success', failure: 'On failure', always: 'Always' };
const WF_APPROVAL_CONDITIONS = { success: 'Approved', failure: 'Rejected', always: 'Always' };
const WF_FAILED = ['failed', 'timeout', 'cancelled'];
const WF_STATUS = {
    waiting: 'Waiting', queued: 'Queued', running: 'Running', approval: 'Waiting for approval', completed: 'Completed', failed: 'Failed',
    timeout: 'Timeout', cancelled: 'Cancelled', skipped: 'Skipped',
};

/* Fixed markup only; names and other data are always set with textContent */
const WF_ICONS = {
    python: '<polyline points="8 7 3 12 8 17"/><polyline points="16 7 21 12 16 17"/><line x1="14" y1="4" x2="10" y2="20"/>',
    ansible: '<circle cx="12" cy="12" r="9"/><polygon points="10 8.5 15.5 12 10 15.5 10 8.5"/>',
    approval: '<circle cx="9" cy="7" r="4"/><path d="M2.5 21v-2a5 5 0 0 1 5-5h3"/><polyline points="13.5 17.5 16.5 20.5 22 14.5"/>',
    missing: '<path d="M12 3 2 20h20z"/><line x1="12" y1="10" x2="12" y2="14"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
    start: '<polygon points="13 2 4 14 11 14 10 22 20 9 13 9 13 2"/>',
    completed: '<polyline points="5 12.5 10 17.5 19 7"/>',
    failed: '<line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/>',
    skipped: '<polygon points="5 5 14 12 5 19 5 5"/><line x1="18" y1="5" x2="18" y2="19"/>',
    waiting: '<circle cx="12" cy="12" r="8.5"/><polyline points="12 7 12 12 15 14"/>',
    running: '<path d="M21 12a9 9 0 1 1-6.2-8.56"/>',
};

function wfIcon(name, size) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    const attributes = {
        viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8,
        'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true',
    };
    Object.entries(attributes).forEach(([key, value]) => svg.setAttribute(key, value));
    svg.innerHTML = WF_ICONS[name];
    return svg;
}

function wfElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
}

function wfConditions(node) {
    return node.kind === 'approval' ? WF_APPROVAL_CONDITIONS : WF_CONDITIONS;
}

class WorkflowGraph {
    constructor(root, options) {
        this.root = root;
        this.nodes = options.nodes;
        this.edges = options.edges;
        this.templates = options.templates;
        this.editable = Boolean(options.editable);
        this.onSelect = options.onSelect || (() => {});
        this.onChange = options.onChange || (() => {});
        this.onPick = options.onPick || (() => {});
        this.onMessage = options.onMessage || (() => {});
        this.statuses = null;
        this.selected = null;
        this.view = { x: 0, y: 0, zoom: 1 };
        this.undoStack = [];
        this.redoStack = [];

        root.classList.add('wf-canvas');
        root.classList.toggle('wf-editable', this.editable);
        this.world = wfElement('div', 'wf-world');
        this.svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        this.svg.setAttribute('class', 'wf-edges');
        this.svg.innerHTML = '<defs>' + Object.keys(WF_CONDITIONS).map((on) =>
            `<marker id="wf-arrow-${on}" class="wf-arrow wf-on-${on}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="9" `
            + 'markerHeight="9" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0 10 5 0 10z"/></marker>').join('') + '</defs>';
        this.edgeLayer = document.createElementNS('http://www.w3.org/2000/svg', 'g');
        this.svg.appendChild(this.edgeLayer);
        this.nodeLayer = wfElement('div');
        this.chipLayer = wfElement('div');
        this.world.append(this.svg, this.chipLayer, this.nodeLayer);
        root.appendChild(this.world);
        this.addControls();
        root.addEventListener('pointerdown', (event) => this.pointerDown(event));
        root.addEventListener('wheel', (event) => this.wheel(event), { passive: false });
        this.render();
        this.fit();
    }

    /* ---------- view ---------- */

    addControls() {
        const bar = wfElement('div', 'wf-controls');
        const add = (text, title, action) => {
            const button = wfElement('button', '', text);
            button.type = 'button';
            button.title = title;
            button.setAttribute('aria-label', title);
            button.addEventListener('click', action);
            bar.appendChild(button);
        };
        add('⛶', 'Show everything', () => this.fit());
        add('+', 'Zoom in', () => this.zoomBy(1.25));
        add('−', 'Zoom out', () => this.zoomBy(0.8));
        if (this.editable) {
            add('⇶', 'Arrange steps', () => this.arrange());
            add('↶', 'Undo (Ctrl+Z)', () => this.undo());
            add('↷', 'Redo (Ctrl+Shift+Z)', () => this.redo());
        }
        this.root.appendChild(bar);
    }

    applyView() {
        const { x, y, zoom } = this.view;
        this.world.style.transform = `translate(${x}px, ${y}px) scale(${zoom})`;
        this.root.style.backgroundSize = `${WF_GRID * zoom}px ${WF_GRID * zoom}px`;
        this.root.style.backgroundPosition = `${x}px ${y}px`;
    }

    zoomBy(factor, clientX, clientY) {
        const box = this.root.getBoundingClientRect();
        const px = clientX === undefined ? box.width / 2 : clientX - box.left;
        const py = clientY === undefined ? box.height / 2 : clientY - box.top;
        const zoom = Math.min(2, Math.max(0.2, this.view.zoom * factor));
        const ratio = zoom / this.view.zoom;
        this.view = { x: px - (px - this.view.x) * ratio, y: py - (py - this.view.y) * ratio, zoom };
        this.applyView();
    }

    wheel(event) {
        if (event.target.closest('.wf-no-pan')) return;
        event.preventDefault();
        const unit = event.deltaMode === 1 ? 16 : 1;
        if (event.ctrlKey || event.metaKey) {
            this.zoomBy(Math.exp(-event.deltaY * unit * 0.005), event.clientX, event.clientY);
        } else {
            this.view.x -= (event.shiftKey ? event.deltaY : event.deltaX) * unit;
            this.view.y -= (event.shiftKey ? 0 : event.deltaY) * unit;
            this.applyView();
        }
    }

    fit() {
        const nodes = Object.values(this.nodes);
        const { width, height } = this.root.getBoundingClientRect();
        if (!nodes.length) {
            this.view = { x: width / 2 - WF_TILE / 2, y: height / 2 - WF_TILE / 2, zoom: 1 };
        } else {
            // room for the names under the tiles and for the connection points
            const left = Math.min(...nodes.map((n) => n.x)) - 60;
            const right = Math.max(...nodes.map((n) => n.x)) + WF_TILE + 60;
            const top = Math.min(...nodes.map((n) => n.y)) - 40;
            const bottom = Math.max(...nodes.map((n) => n.y)) + WF_TILE + 70;
            const zoom = Math.max(0.2, Math.min(1, width / (right - left), height / (bottom - top)));
            this.view = { x: (width - (left + right) * zoom) / 2, y: (height - (top + bottom) * zoom) / 2, zoom };
        }
        this.applyView();
    }

    toWorld(clientX, clientY) {
        const box = this.root.getBoundingClientRect();
        return { x: (clientX - box.left - this.view.x) / this.view.zoom, y: (clientY - box.top - this.view.y) / this.view.zoom };
    }

    center() {
        const box = this.root.getBoundingClientRect();
        return this.toWorld(box.left + box.width / 2, box.top + box.height / 2);
    }

    /* ---------- drawing ---------- */

    render() {
        this.nodeLayer.replaceChildren(...Object.keys(this.nodes).map((key) => this.drawNode(key)));
        this.renderEdges();
    }

    inputs(key) {
        return this.edges.filter((edge) => edge.to === key);
    }

    isSelected(kind, id) {
        return Boolean(this.selected) && this.selected.kind === kind && this.selected.id === id;
    }

    drawNode(key) {
        const node = this.nodes[key];
        const template = this.templates[node.template_id];
        const status = this.statuses && this.statuses[key] && this.statuses[key].status;
        const element = wfElement('div', 'wf-node');
        element.dataset.key = key;
        element.style.left = `${node.x}px`;
        element.style.top = `${node.y}px`;
        element.classList.toggle('wf-selected', this.isSelected('node', key));
        element.classList.toggle('wf-start', !this.inputs(key).length);
        if (status) element.classList.add(`wf-st-${status}`);

        const tile = wfElement('button', 'wf-tile');
        tile.type = 'button';
        tile.setAttribute('aria-label', `Step ${node.name}${status ? `, ${WF_STATUS[status]}` : ''}`);
        tile.addEventListener('click', (event) => {
            // Enter or Space; mouse and touch are handled by pointerDown
            if (event.detail === 0) this.select({ kind: 'node', id: key });
        });
        const isApproval = node.kind === 'approval';
        const type = isApproval ? 'approval' : template ? template.type : 'missing';
        const icon = wfElement('span', `wf-icon wf-icon-${type}`);
        icon.appendChild(wfIcon(type, 42));
        tile.appendChild(icon);
        if (!this.inputs(key).length) {
            const start = wfElement('span', 'wf-start-mark');
            start.title = 'Starts with the workflow';
            start.appendChild(wfIcon('start', 16));
            tile.appendChild(start);
        }
        if (status) {
            const badge = wfElement('span', 'wf-badge');
            badge.title = WF_STATUS[status];
            badge.appendChild(wfIcon({ queued: 'waiting', approval: 'waiting', timeout: 'failed', cancelled: 'failed' }[status] || status, 14));
            tile.appendChild(badge);
        }
        element.appendChild(tile);

        if (!this.statuses || this.inputs(key).length) element.appendChild(wfElement('span', 'wf-port wf-port-in'));
        if (this.editable) {
            Object.entries(wfConditions(node)).forEach(([on, label]) => {
                const port = wfElement('span', `wf-port wf-port-out wf-on-${on}`);
                port.dataset.on = on;
                port.style.top = `${WF_PORTS[on]}px`;
                port.title = `${label}: drag to a step, or click to add one`;
                if (!this.edges.some((edge) => edge.from === key && edge.on === on)) port.classList.add('wf-port-free');
                element.appendChild(port);
            });
        }

        const label = wfElement('div', 'wf-label');
        label.appendChild(wfElement('div', 'wf-name', node.name));
        let detail = template ? template.target || template.file : 'Template deleted';
        if (isApproval) detail = node.timeout_hours ? `Approval within ${node.timeout_hours} h` : 'Approval';
        if (status) detail = WF_STATUS[status];
        label.appendChild(wfElement('div', 'wf-detail', detail));
        element.appendChild(label);
        return element;
    }

    edgePoints(edge) {
        const from = this.nodes[edge.from];
        const to = this.nodes[edge.to];
        return [from.x + WF_TILE, from.y + WF_PORTS[edge.on], to.x - 7, to.y + WF_TILE / 2];
    }

    static curve([x1, y1, x2, y2]) {
        const bend = x2 >= x1 + 40 ? (x2 - x1) / 2 : Math.max(80, Math.min(260, (x1 - x2) / 2 + 80));
        return { path: `M${x1} ${y1} C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}`, middle: [(x1 + x2) / 2, (y1 + y2) / 2] };
    }

    static svgPath(className, path) {
        const element = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        element.setAttribute('class', className);
        element.setAttribute('d', path);
        return element;
    }

    edgeState(edge) {
        // In a run: was this connection followed, is it out of the question, or still open?
        const status = this.statuses && this.statuses[edge.from] && this.statuses[edge.from].status;
        if (!status || ['waiting', 'queued', 'running', 'approval'].includes(status)) return '';
        const followed = status === 'completed' ? edge.on !== 'failure' : WF_FAILED.includes(status) && edge.on !== 'success';
        if (!followed) return 'wf-edge-unused';
        return ['queued', 'running', 'approval'].includes(this.statuses[edge.to].status) ? 'wf-edge-active' : 'wf-edge-followed';
    }

    renderEdges() {
        const paths = [];
        const chips = [];
        this.edges.forEach((edge) => {
            const id = `${edge.from}>${edge.to}`;
            const { path, middle } = WorkflowGraph.curve(this.edgePoints(edge));
            const group = document.createElementNS('http://www.w3.org/2000/svg', 'g');
            group.setAttribute('class', `wf-edge wf-on-${edge.on} ${this.edgeState(edge)}`);
            group.classList.toggle('wf-selected', this.isSelected('edge', id));
            group.dataset.edge = id;
            const line = WorkflowGraph.svgPath('wf-line', path);
            line.setAttribute('marker-end', `url(#wf-arrow-${edge.on})`);
            group.append(WorkflowGraph.svgPath('wf-hit', path), line);
            paths.push(group);

            const chip = wfElement('button', `wf-chip wf-on-${edge.on}`, wfConditions(this.nodes[edge.from])[edge.on]);
            chip.type = 'button';
            chip.dataset.edge = id;
            chip.disabled = !this.editable;
            chip.style.left = `${middle[0]}px`;
            chip.style.top = `${middle[1]}px`;
            chip.classList.toggle('wf-selected', this.isSelected('edge', id));
            chip.addEventListener('click', (event) => {
                if (event.detail === 0) this.select({ kind: 'edge', id });
            });
            chips.push(chip);
        });
        this.edgeLayer.replaceChildren(...paths);
        this.chipLayer.replaceChildren(...chips);
    }

    setStatuses(statuses) {
        this.statuses = statuses;
        this.render();
    }

    select(selected) {
        this.selected = selected;
        this.render();
        this.onSelect(selected);
    }

    findEdge(id) {
        return this.edges.find((edge) => `${edge.from}>${edge.to}` === id);
    }

    /* ---------- mouse and touch ---------- */

    pointerDown(event) {
        if (event.button > 1 || event.target.closest('.wf-no-pan, .wf-controls')) return;
        const port = event.target.closest('.wf-port-out');
        const nodeElement = event.target.closest('.wf-node');
        const edgeElement = event.target.closest('[data-edge]');
        if (event.button === 0 && this.editable && port) {
            event.preventDefault();
            this.dragConnection(event, nodeElement.dataset.key, port.dataset.on);
        } else if (event.button === 0 && nodeElement) {
            this.dragNode(event, nodeElement);
        } else if (event.button === 0 && this.editable && edgeElement) {
            this.select({ kind: 'edge', id: edgeElement.dataset.edge });
        } else {
            event.preventDefault();
            this.dragView(event);
        }
    }

    track(event, move, end) {
        // Follows this pointer until it is released; end(event, moved, cancelled)
        const startX = event.clientX;
        const startY = event.clientY;
        let moved = false;
        const onMove = (e) => {
            if (e.pointerId !== event.pointerId) return;
            if (!moved && Math.hypot(e.clientX - startX, e.clientY - startY) < 4) return;
            moved = true;
            move(e, e.clientX - startX, e.clientY - startY);
        };
        const stop = (e, cancelled) => {
            window.removeEventListener('pointermove', onMove);
            window.removeEventListener('pointerup', onUp);
            window.removeEventListener('pointercancel', onCancel);
            window.removeEventListener('keydown', onKey, true);
            end(e, moved, cancelled);
        };
        const onUp = (e) => { if (e.pointerId === event.pointerId) stop(e, false); };
        const onCancel = (e) => { if (e.pointerId === event.pointerId) stop(e, true); };
        const onKey = (e) => {
            if (e.key === 'Escape') {
                e.stopPropagation();
                stop(e, true);
            }
        };
        window.addEventListener('pointermove', onMove);
        window.addEventListener('pointerup', onUp);
        window.addEventListener('pointercancel', onCancel);
        window.addEventListener('keydown', onKey, true);
    }

    dragView(event) {
        const { x, y } = this.view;
        this.root.classList.add('wf-panning');
        this.track(event, (e, dx, dy) => {
            this.view.x = x + dx;
            this.view.y = y + dy;
            this.applyView();
        }, (e, moved) => {
            this.root.classList.remove('wf-panning');
            if (!moved) this.select(null);
        });
    }

    dragNode(event, element) {
        const key = element.dataset.key;
        const node = this.nodes[key];
        const { x, y } = node;
        const before = this.snapshot();
        this.track(event, (e, dx, dy) => {
            if (!this.editable) return;
            node.x = Math.round((x + dx / this.view.zoom) / WF_GRID) * WF_GRID;
            node.y = Math.round((y + dy / this.view.zoom) / WF_GRID) * WF_GRID;
            element.style.left = `${node.x}px`;
            element.style.top = `${node.y}px`;
            this.renderEdges();
        }, (e, moved, cancelled) => {
            if (cancelled) {
                node.x = x;
                node.y = y;
                this.render();
            } else if (!moved || !this.editable) {
                this.select({ kind: 'node', id: key });
            } else if (node.x !== x || node.y !== y) {
                this.changed(before);
            }
        });
    }

    dragConnection(event, from, on) {
        const node = this.nodes[from];
        const line = WorkflowGraph.svgPath(`wf-line wf-line-new wf-on-${on}`, '');
        let target = null;
        const mark = (element) => {
            if (target) target.classList.remove('wf-target');
            target = element;
            if (target) target.classList.add('wf-target');
        };
        this.edgeLayer.appendChild(line);
        this.root.classList.add('wf-connecting');
        this.track(event, (e) => {
            const point = this.toWorld(e.clientX, e.clientY);
            line.setAttribute('d', WorkflowGraph.curve([node.x + WF_TILE, node.y + WF_PORTS[on], point.x, point.y]).path);
            const under = document.elementFromPoint(e.clientX, e.clientY);
            const element = under && under.closest('.wf-node');
            mark(element && this.root.contains(element) && element.dataset.key !== from ? element : null);
        }, (e, moved, cancelled) => {
            const to = target && target.dataset.key;
            mark(null);
            line.remove();
            this.root.classList.remove('wf-connecting');
            if (cancelled) return;
            if (to) {
                this.connect(from, to, on);
            } else if (moved) {
                const under = document.elementFromPoint(e.clientX, e.clientY);
                if (!under || !this.root.contains(under) || under.closest('.wf-node, .wf-no-pan, .wf-controls')) return;
                const point = this.toWorld(e.clientX, e.clientY);
                this.onPick({ from, on, x: point.x, y: point.y - WF_TILE / 2 });
            } else {
                this.onPick({ from, on });
            }
        });
    }

    /* ---------- changes (editor) ---------- */

    snapshot() {
        return JSON.stringify({ nodes: this.nodes, edges: this.edges });
    }

    changed(before) {
        // before: snapshot() taken before the change, for undo
        this.undoStack.push(before);
        if (this.undoStack.length > 100) this.undoStack.shift();
        this.redoStack = [];
        this.render();
        this.onChange();
    }

    restore(from, to) {
        if (!from.length) return;
        to.push(this.snapshot());
        const { nodes, edges } = JSON.parse(from.pop());
        this.nodes = nodes;
        this.edges = edges;
        this.select(null);
        this.onChange();
    }

    undo() { this.restore(this.undoStack, this.redoStack); }

    redo() { this.restore(this.redoStack, this.undoStack); }

    leadsTo(from, to) {
        const open = [from];
        const seen = new Set();
        while (open.length) {
            const key = open.pop();
            if (key === to) return true;
            if (seen.has(key)) continue;
            seen.add(key);
            this.edges.forEach((edge) => { if (edge.from === key) open.push(edge.to); });
        }
        return false;
    }

    connect(from, to, on) {
        if (this.leadsTo(to, from)) {
            this.onMessage('This connection would create a loop');
            return;
        }
        const before = this.snapshot();
        const existing = this.findEdge(`${from}>${to}`);
        if (existing && existing.on === on) return;
        if (existing) existing.on = on;
        else this.edges.push({ from, to, on });
        this.changed(before);
    }

    addNode(templateId, position) {
        // templateId null: an approval step
        // position: { x, y } and/or { from, on } of the step it follows
        const before = this.snapshot();
        const previous = position && position.from && this.nodes[position.from];
        let place = position;
        if (!place || place.x === undefined) {
            if (previous) {
                const offset = { always: -WF_ROW, success: 0, failure: WF_ROW }[position.on];
                place = { x: previous.x + WF_COLUMN, y: previous.y + offset };
            } else if (Object.keys(this.nodes).length) {
                const center = this.center();
                place = { x: center.x - WF_TILE / 2, y: center.y - WF_TILE / 2 };
            } else {
                place = { x: 0, y: 0 };
            }
        }
        const x = Math.round(place.x / WF_GRID) * WF_GRID;
        let y = Math.round(place.y / WF_GRID) * WF_GRID;
        while (Object.values(this.nodes).some((n) => Math.abs(n.x - x) < 140 && Math.abs(n.y - y) < 160)) y += WF_GRID;

        let number = 1;
        while (this.nodes[`n${number}`]) number += 1;
        const key = `n${number}`;
        const names = Object.values(this.nodes).map((n) => n.name);
        const isApproval = templateId === null;
        const base = isApproval ? 'Approval' : this.templates[templateId].name;
        let name = base;
        for (let i = 2; names.includes(name); i += 1) name = `${base} ${i}`;
        this.nodes[key] = {
            name, kind: isApproval ? 'approval' : 'template', template_id: templateId, instructions: '', timeout_hours: 0,
            run_if: 'any', x, y,
        };
        if (previous) this.edges.push({ from: position.from, to: key, on: position.on });
        this.selected = { kind: 'node', id: key };
        this.changed(before);
        this.reveal(key);
        this.onSelect(this.selected);
        return key;
    }

    reveal(key) {
        // Moves the view if a step is outside of it or behind the side panel on the right
        const node = this.nodes[key];
        const { width: fullWidth, height } = this.root.getBoundingClientRect();
        const width = fullWidth > 700 ? fullWidth - 340 : fullWidth;
        const left = node.x * this.view.zoom + this.view.x;
        const top = node.y * this.view.zoom + this.view.y;
        const size = WF_TILE * this.view.zoom;
        if (left < 40) this.view.x += 40 - left;
        if (left + size > width - 60) this.view.x -= left + size - width + 60;
        if (top < 40) this.view.y += 40 - top;
        if (top + size > height - 80) this.view.y -= top + size - height + 80;
        this.applyView();
    }

    removeSelected() {
        if (!this.editable || !this.selected) return;
        const before = this.snapshot();
        const { kind, id } = this.selected;
        if (kind === 'node') {
            delete this.nodes[id];
            this.edges = this.edges.filter((edge) => edge.from !== id && edge.to !== id);
        } else {
            this.edges = this.edges.filter((edge) => `${edge.from}>${edge.to}` !== id);
        }
        this.selected = null;
        this.changed(before);
        this.onSelect(null);
    }

    update(change) {
        // Runs change() on the graph as one step for undo
        const before = this.snapshot();
        change();
        if (this.snapshot() !== before) this.changed(before);
    }

    arrange() {
        // One column per step in the longest chain; inside a column close to the steps before
        const keys = Object.keys(this.nodes);
        if (!keys.length) return;
        const before = this.snapshot();
        const level = Object.fromEntries(keys.map((key) => [key, 0]));
        for (let i = 0; i < keys.length; i += 1) {
            this.edges.forEach((edge) => { level[edge.to] = Math.max(level[edge.to], level[edge.from] + 1); });
        }
        const order = { always: -0.3, success: 0, failure: 0.3 };
        const row = {};
        const columns = [];
        keys.forEach((key) => { (columns[level[key]] = columns[level[key]] || []).push(key); });
        columns.forEach((column) => {
            const wish = Object.fromEntries(column.map((key) => {
                const inputs = this.inputs(key);
                const sum = inputs.reduce((total, edge) => total + row[edge.from] + order[edge.on], 0);
                return [key, inputs.length ? sum / inputs.length : this.nodes[key].y / 10000];
            }));
            column.sort((a, b) => wish[a] - wish[b]);
            const middle = column.reduce((total, key) => total + wish[key], 0) / column.length;
            column.forEach((key, index) => { row[key] = Math.round((middle + index - (column.length - 1) / 2) * 2) / 2; });
        });
        keys.forEach((key) => {
            this.nodes[key].x = level[key] * WF_COLUMN;
            this.nodes[key].y = Math.round(row[key] * WF_ROW / WF_GRID) * WF_GRID;
        });
        if (this.snapshot() !== before) this.changed(before);
        this.fit();
    }
}
