/* Histórico (RF11): GET /api/analises/?page=&nivel=&q=&ordem= */
(function () {
  const estado = { pagina: 1, nivel: "", q: "", ordem: "" };
  const POR_PAGINA = 8;
  const $ = (id) => document.getElementById(id);

  async function carregar() {
    const p = new URLSearchParams({ page: estado.pagina });
    if (estado.nivel) p.set("nivel", estado.nivel);
    if (estado.q) p.set("q", estado.q);
    if (estado.ordem) p.set("ordem", estado.ordem);
    const r = await App.api("/api/analises/?" + p);
    if (!r.ok) { $("linhas").innerHTML = `<tr><td colspan="5" class="p-4">Não foi possível carregar o histórico.</td></tr>`; return; }

    const { count, results } = r.dados;
    $("contagem").textContent = `${count} análise${count === 1 ? "" : "s"} guardada${count === 1 ? "" : "s"}`;
    $("linhas").innerHTML = results.length ? results.map(a => `
      <tr>
        <td class="ps-3 text-secondary text-nowrap">${App.data(a.data_analise)}</td>
        <td class="mono">${App.esc(a.url_original)}</td>
        <td><span class="etiqueta e-${a.nivel_risco}">${App.esc(a.nivel_texto)}</span></td>
        <td><b>${a.pontuacao}</b>/100</td>
        <td class="text-end pe-3"><a class="btn btn-outline-secondary btn-sm text-nowrap" href="/analises/${a.id}/">Ver detalhe</a></td>
      </tr>`).join("")
      : `<tr><td colspan="5" class="p-4 text-center text-secondary">Sem análises para mostrar.</td></tr>`;

    const inicio = count ? (estado.pagina - 1) * POR_PAGINA + 1 : 0;
    $("intervalo").textContent = `A mostrar ${inicio}–${inicio + results.length - (count ? 1 : 0)} de ${count}`;

    const total = Math.max(1, Math.ceil(count / POR_PAGINA));
    const botao = (rotulo, pag, ativo = false, inativo = false) =>
      `<button class="btn btn-sm ${ativo ? "btn-primary" : "btn-outline-secondary"}" data-pag="${pag}" ${inativo ? "disabled" : ""}>${rotulo}</button>`;
    let html = botao("‹", estado.pagina - 1, false, estado.pagina === 1);
    for (let i = 1; i <= total; i++) html += botao(i, i, i === estado.pagina);
    html += botao("›", estado.pagina + 1, false, estado.pagina === total);
    $("paginas").innerHTML = html;
  }

  $("paginas").addEventListener("click", (e) => {
    const b = e.target.closest("[data-pag]");
    if (b && !b.disabled) { estado.pagina = Number(b.dataset.pag); carregar(); }
  });
  $("filtros").addEventListener("click", (e) => {
    const b = e.target.closest("[data-nivel]");
    if (!b) return;
    document.querySelectorAll("#filtros .filtro").forEach(x => x.classList.toggle("ativo", x === b));
    estado.nivel = b.dataset.nivel; estado.pagina = 1; carregar();
  });
  let atraso;
  $("pesquisa").addEventListener("input", (e) => {
    clearTimeout(atraso);
    atraso = setTimeout(() => { estado.q = e.target.value.trim(); estado.pagina = 1; carregar(); }, 300);
  });
  $("ordem").addEventListener("change", (e) => { estado.ordem = e.target.value; estado.pagina = 1; carregar(); });

  carregar();
})();
