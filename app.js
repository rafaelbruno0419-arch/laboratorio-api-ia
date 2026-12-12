'use strict';

(() => {
  const $ = id => document.getElementById(id);
  const provider = $('provider');
  const keyInput = $('api-key');
  const modelInput = $('model');
  const baseInput = $('base-url');
  const maxRange = $('max-tokens');
  const maxNumber = $('max-tokens-number');
  const tokenValue = $('token-value');
  const form = $('chat-form');
  const promptInput = $('prompt');
  const messagesBox = $('messages');
  const sendButton = form.querySelector('button[type="submit"]');
  const history = [];
  let waiting = false;

  const modelExamples = {
    openai: ['gpt-4o-mini', 'gpt-4o'],
    anthropic: ['claude-3-5-sonnet-latest', 'claude-3-5-haiku-latest'],
    gemini: ['gemini-2.0-flash', 'gemini-1.5-flash'],
    custom: ['nome-do-modelo']
  };
  const hints = {
    openai: 'Exemplo de identificador: gpt-4o-mini. Confira os modelos habilitados na sua conta.',
    anthropic: 'Exemplo de identificador: claude-3-5-sonnet-latest. Confira os modelos habilitados na sua conta.',
    gemini: 'Exemplo de identificador: gemini-2.0-flash. Confira os modelos habilitados na sua conta.',
    custom: 'Use o ID esperado pelo endpoint OpenAI compatível.'
  };

  function updateProvider() {
    const kind = provider.value;
    $('base-url-wrap').classList.toggle('hidden', kind !== 'custom');
    modelInput.placeholder = `Ex.: ${modelExamples[kind][0]}`;
    $('model-hint').textContent = hints[kind];
  }
  provider.addEventListener('change', updateProvider);
  updateProvider();

  $('toggle-key').addEventListener('click', () => {
    const reveal = keyInput.type === 'password';
    keyInput.type = reveal ? 'text' : 'password';
    $('toggle-key').textContent = reveal ? 'Ocultar' : 'Mostrar';
    $('toggle-key').setAttribute('aria-label', reveal ? 'Ocultar chave' : 'Mostrar chave');
  });

  function setTokens(value) {
    const number = Math.max(1, Math.min(8192, Number.parseInt(value, 10) || 1));
    maxRange.value = String(number);
    maxNumber.value = String(number);
    tokenValue.textContent = String(number);
  }
  maxRange.addEventListener('input', () => setTokens(maxRange.value));
  maxNumber.addEventListener('input', () => { if (maxNumber.value !== '') setTokens(maxNumber.value); });
  maxNumber.addEventListener('blur', () => setTokens(maxNumber.value));

  function addMessage(role, text, usage = null, error = false) {
    const empty = $('empty-state');
    if (empty) empty.remove();
    const item = document.createElement('article');
    item.className = `message ${role}`;
    const meta = document.createElement('div');
    meta.className = 'message-meta';
    meta.textContent = role === 'user' ? 'VOCÊ' : 'MODELO';
    const bubble = document.createElement('div');
    bubble.className = `bubble${error ? ' error-bubble' : ''}`;
    bubble.textContent = text;
    item.append(meta, bubble);
    if (usage && (usage.inputTokens != null || usage.outputTokens != null || usage.totalTokens != null)) {
      const details = document.createElement('div');
      details.className = 'usage';
      const parts = [];
      if (usage.inputTokens != null) parts.push(`entrada ${usage.inputTokens}`);
      if (usage.outputTokens != null) parts.push(`saída ${usage.outputTokens}`);
      if (usage.totalTokens != null) parts.push(`total ${usage.totalTokens}`);
      details.textContent = `${parts.join(' · ')} tokens reportados`;
      item.append(details);
    }
    messagesBox.append(item);
    messagesBox.scrollTop = messagesBox.scrollHeight;
    return item;
  }

  $('clear-chat').addEventListener('click', () => {
    history.splice(0, history.length);
    messagesBox.replaceChildren();
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.id = 'empty-state';
    const orb = document.createElement('div'); orb.className = 'empty-orb'; orb.textContent = '✳';
    const title = document.createElement('h3'); title.textContent = 'Uma conversa em branco';
    const p = document.createElement('p'); p.textContent = 'Configure sua conexão e envie uma mensagem para começar.';
    const note = document.createElement('span'); note.className = 'no-autosend'; note.textContent = 'Nada será enviado sem sua ação.';
    empty.append(orb, title, p, note); messagesBox.append(empty);
    $('chat-subtitle').textContent = 'Pronta quando você estiver';
  });

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (waiting) return;
    const text = promptInput.value.trim();
    const apiKey = keyInput.value.trim();
    const model = modelInput.value.trim();
    if (!text) return;
    if (!apiKey || !model) {
      addMessage('assistant', 'Antes de enviar, informe a chave de API e o identificador exato do modelo.', null, true);
      return;
    }
    if (provider.value === 'custom' && !baseInput.value.trim()) {
      addMessage('assistant', 'Informe a URL base HTTPS do provedor personalizado.', null, true);
      return;
    }

    history.push({ role: 'user', content: text });
    addMessage('user', text);
    promptInput.value = '';
    waiting = true;
    sendButton.disabled = true;
    sendButton.querySelector('span:first-child').textContent = 'Enviando…';
    $('chat-subtitle').textContent = `${provider.options[provider.selectedIndex].text} · ${model}`;
    const loading = addMessage('assistant', 'Aguardando resposta…');
    try {
      const response = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          provider: provider.value,
          apiKey,
          model,
          maxTokens: Number(maxNumber.value),
          messages: history,
          ...(provider.value === 'custom' ? { baseUrl: baseInput.value.trim() } : {})
        })
      });
      const result = await response.json().catch(() => ({}));
      loading.remove();
      if (!response.ok) throw new Error(result.error || `Falha da API (HTTP ${response.status}).`);
      history.push({ role: 'assistant', content: result.text });
      addMessage('assistant', result.text, result.usage);
    } catch (error) {
      loading.remove();
      addMessage('assistant', error.message || 'Não foi possível concluir a solicitação.', null, true);
    } finally {
      waiting = false;
      sendButton.disabled = false;
      sendButton.querySelector('span:first-child').textContent = 'Enviar';
      promptInput.focus();
    }
  });

  promptInput.addEventListener('keydown', event => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      form.requestSubmit();
    }
  });
  window.addEventListener('pagehide', () => {
    keyInput.value = '';
    history.splice(0, history.length);
  });
})();
