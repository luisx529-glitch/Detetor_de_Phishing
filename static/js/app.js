/* Funções comuns usadas por todas as páginas. */
const App = {
  // Lê o token CSRF do cookie (necessário para POST com sessão do Django)
  csrf() {
    const m = document.cookie.match(/(?:^|;\s*)csrftoken=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : "";
  },

  // Pedido à API. Devolve {ok, status, dados}
  async api(url, opcoes = {}) {
    const resposta = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRFToken": App.csrf(), Accept: "application/json" },
      ...opcoes,
    });
    let dados = null;
    try { dados = await resposta.json(); } catch (e) { /* sem corpo */ }
    return { ok: resposta.ok, status: resposta.status, dados };
  },

  // Escapa texto antes de o colocar no HTML (os URLs vêm do utilizador!)
  esc(texto) {
    return String(texto ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  },

  data(iso, curta = false) {
    const d = new Date(iso);
    const op = curta ? { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }
                     : { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" };
    return d.toLocaleString("pt-PT", op).replace(",", "");
  },

  corNivel: { ALTO: "#dc2626", MEDIO: "#f59e0b", BAIXO: "#22c55e" },
};
