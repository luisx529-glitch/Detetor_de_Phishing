/* Dashboard (RF12): GET /api/estatisticas/ */
(async function () {
  const $ = (id) => document.getElementById(id);
  const r = await App.api("/api/estatisticas/");
  if (!r.ok) return;
  const s = r.dados;

  $("k-total").textContent = s.total;
  $("d-total").textContent = s.total;
  let acumulado = 0;
  const fatias = [];
  for (const n of ["ALTO", "MEDIO", "BAIXO"]) {
    const v = s.por_nivel[n] || 0;
    const pct = s.total ? Math.round((v / s.total) * 100) : 0;
    $("k-" + n).textContent = v;
    $("p-" + n).textContent = s.total ? pct + "%" : "";
    const ini = s.total ? (acumulado / s.total) * 100 : 0;
    acumulado += v;
    const fim = s.total ? (acumulado / s.total) * 100 : 0;
    fatias.push(`${App.corNivel[n]} ${ini}% ${fim}%`);
  }
  $("donut").style.background = s.total ? `conic-gradient(${fatias.join(",")})` : "#eef1f6";

  const max = Math.max(1, ...s.indicadores_mais_detetados.map(i => i.total));
  $("barras").innerHTML = s.indicadores_mais_detetados.length ? s.indicadores_mais_detetados.map(i => `
    <div class="row align-items-center g-2 mt-2">
      <div class="col-5 small">${App.esc(i.nome)}</div>
      <div class="col-6"><div class="barra"><div style="width:${(i.total / max) * 100}%"></div></div></div>
      <div class="col-1 small fw-bold">${i.total}</div>
    </div>`).join("") : `<p class="small text-secondary mt-3">Ainda não há indicadores detetados.</p>`;

  $("ultimas").innerHTML = s.ultimas_analises.length ? s.ultimas_analises.map(a => `
    <tr><td class="ps-3 text-secondary text-nowrap">${App.data(a.data_analise, true)}</td>
    <td class="mono"><a href="/analises/${a.id}/" class="text-reset">${App.esc(a.url_original)}</a></td>
    <td><span class="etiqueta e-${a.nivel_risco}">${App.esc(a.nivel_texto)}</span></td></tr>`).join("")
    : `<tr><td colspan="3" class="p-4 text-center text-secondary">Ainda não fez nenhuma análise.</td></tr>`;
})();
