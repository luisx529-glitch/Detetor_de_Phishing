/* Página de resultado: pede GET /api/analises/<id>/ e mostra RF3–RF10. */
(async function () {
  const raiz = document.getElementById("resultado");
  const $ = (id) => document.getElementById(id);
  const r = await App.api(`/api/analises/${raiz.dataset.id}/`);
  $("carregar").hidden = true;

  if (!r.ok) {
    $("erro").textContent = r.status === 404
      ? "Esta análise não existe ou não pertence à sua sessão."
      : "Não foi possível carregar o resultado.";
    $("erro").hidden = false;
    return;
  }
  const a = r.dados;

  // RF9 — pontuação e nível
  const cor = App.corNivel[a.nivel_risco];
  $("cartao-risco").style.borderTop = `5px solid ${cor}`;
  $("medidor").style.background = `conic-gradient(${cor} 0 ${a.pontuacao}%, #eef1f6 ${a.pontuacao}% 100%)`;
  $("pontuacao").textContent = a.pontuacao;
  $("nivel").textContent = "RISCO " + a.nivel_texto.toUpperCase();
  $("nivel").className = `etiqueta fs-6 px-3 py-2 e-${a.nivel_risco}`;
  $("recomendacao").innerHTML = {
    ALTO: "Recomendação: <b>não abra este link</b> nem introduza dados pessoais.",
    MEDIO: "Recomendação: <b>tenha cuidado</b>. Confirme o remetente antes de abrir o link.",
    BAIXO: "Não foram encontrados sinais fortes de phishing. Mantenha a atenção habitual.",
  }[a.nivel_risco];

  // RF3/RF4/RF5 — detalhes
  const linhas = [
    ["Protocolo", a.usa_https ? "<b>HTTPS</b>" : "<b>HTTP</b> (sem HTTPS)"],
    ["Domínio", `<span class="mono">${App.esc(a.dominio)}</span>`],
    ["Subdomínio", a.subdominio ? `<span class="mono">${App.esc(a.subdominio)}</span>` : "Nenhum"],
    ["Endereço IP", a.usa_ip ? "<b>Sim</b>" : "Não usa"],
    ["Caminho", a.caminho ? `<span class="mono">${App.esc(a.caminho)}</span>` : "—"],
  ];
  if (a.url_final && a.url_final !== a.url_original)
    linhas.push(["Destino final", `<span class="mono">${App.esc(a.url_final)}</span>`]);
  $("detalhes").innerHTML = linhas.map(([k, v]) => `<tr><td class="text-secondary">${k}</td><td>${v}</td></tr>`).join("");

  $("data").textContent = "URL analisado · " + App.data(a.data_analise);
  $("url").textContent = a.url_original;

  // RF6/RF10 — motivos
  const n = a.motivos.length;
  $("titulo-motivos").textContent = n ? "Porque é que este link é suspeito?" : "Não encontrámos indicadores suspeitos";
  $("sub-motivos").textContent = n ? `${n} indicador${n > 1 ? "es" : ""} encontrado${n > 1 ? "s" : ""}`
                                   : "Nenhuma das verificações encontrou características associadas a phishing.";
  $("motivos").innerHTML = a.motivos.map(m => `
    <div class="motivo">
      <span class="etiqueta ${m.pontos >= 15 ? "e-ALTO" : "e-MEDIO"}">+${m.pontos}</span>
      <div><h3 class="h6 fw-semibold mb-1">${App.esc(m.nome)}</h3>
      <p class="small text-secondary mb-0">${App.esc(m.explicacao)}</p></div>
    </div>`).join("");

  // RF7 — redirecionamentos
  let red;
  if (a.redirecionamentos.length) {
    red = `<div class="mono small lh-lg">1. ${App.esc(a.redirecionamentos[0].url_origem)}` +
      a.redirecionamentos.map(s =>
        `<br><span class="text-secondary">↓ ${s.codigo_http}${s.mudou_dominio ? " · outro domínio" : ""}</span><br>${s.ordem + 1}. ${App.esc(s.url_destino)}`
      ).join("") + "</div>";
  } else {
    red = `<p class="small mb-0">Nenhum redirecionamento encontrado.</p>`;
  }
  if (a.aviso_redirecionamentos) red += `<p class="small text-secondary mt-2 mb-0">${App.esc(a.aviso_redirecionamentos)}</p>`;
  $("redirecionamentos").innerHTML = red;

  // RF8 — reputação
  $("reputacao").innerHTML = a.reputacao.length ? a.reputacao.map(c => `
    <div class="d-flex justify-content-between align-items-start gap-2 mb-2">
      <div><div class="small">${App.esc(c.fonte)}</div><div class="small text-secondary">${App.esc(c.detalhe || "")}</div></div>
      <span class="etiqueta e-${c.estado}">${App.esc(c.estado_texto)}</span>
    </div>`).join("") : `<p class="small mb-0">Nenhuma fonte de reputação ativa.</p>`;

  $("conteudo").hidden = false;
})();
