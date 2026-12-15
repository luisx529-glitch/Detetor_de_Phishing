/* Homepage: valida o URL no browser (RF1/RF2) e envia-o à API. */
(function () {
  const form = document.getElementById("form-analise");
  const campo = document.getElementById("campo-url");
  const botao = document.getElementById("botao-analisar");
  const erro = document.getElementById("erro-url");
  const progresso = document.getElementById("progresso");
  const cartoes = document.getElementById("cartoes");

  function mostrarErro(msg) {
    erro.textContent = "⚠ " + msg;
    erro.hidden = false;
    campo.classList.add("is-invalid");
  }
  function limparErro() { erro.hidden = true; campo.classList.remove("is-invalid"); }

  // Validação rápida no browser; a validação definitiva é feita no servidor.
  function validarNoBrowser(texto) {
    if (!texto) return "Introduza um URL para iniciar a análise.";
    if (/\s/.test(texto)) return "O texto introduzido não é um URL válido: contém espaços.";
    let url = texto.includes("://") ? texto : "https://" + texto;
    try {
      const u = new URL(url);
      if (!["http:", "https:"].includes(u.protocol)) return "Só são aceites endereços http:// ou https://.";
      if (!u.hostname.includes(".")) return "O texto introduzido não é um URL válido. Exemplo: https://www.exemplo.pt";
    } catch (e) {
      return "O texto introduzido não é um URL válido. Exemplo: https://www.exemplo.pt";
    }
    return null;
  }

  // Animação dos passos enquanto se espera pela resposta da API
  let temporizador;
  function animarPassos() {
    const passos = [...document.querySelectorAll("#passos [data-p]")];
    let i = 0;
    const avancar = () => {
      passos.forEach((p, k) => {
        p.className = k < i ? "" : k === i ? "atual" : "pendente";
        p.textContent = (k < i ? "✅ " : k === i ? "⏳ " : "○ ") + p.textContent.replace(/^(✅|⏳|○)\s/, "");
      });
      document.getElementById("barra").style.width = Math.min(95, 15 + i * 20) + "%";
      if (i < passos.length - 1) i++;
    };
    avancar();
    temporizador = setInterval(avancar, 900);
  }

  campo.addEventListener("input", limparErro);

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const texto = campo.value.trim();
    const problema = validarNoBrowser(texto);
    if (problema) { mostrarErro(problema); return; }

    botao.disabled = true;
    cartoes.hidden = true;
    progresso.hidden = false;
    document.getElementById("progresso-url").textContent = texto;
    animarPassos();

    try {
      const r = await App.api("/api/analises/", { method: "POST", body: JSON.stringify({ url: texto }) });
      clearInterval(temporizador);
      if (r.ok) {
        window.location.href = `/analises/${r.dados.id}/`;
        return;
      }
      mostrarErro((r.dados && (r.dados.erro || r.dados.detail)) || "Ocorreu um erro na análise.");
    } catch (e) {
      clearInterval(temporizador);
      mostrarErro("Não foi possível contactar o servidor.");
    }
    progresso.hidden = true;
    cartoes.hidden = false;
    botao.disabled = false;
  });
})();
