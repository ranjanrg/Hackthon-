document.getElementById("scan-btn").addEventListener("click", scanText);

async function scanText() {
  const text = document.getElementById("scan-input").value.trim();
  const lang = document.getElementById("lang-select").value;
  if (!text) {
    alert("Please enter a URL or SMS.");
    return;
  }

  const response = await fetch("/api/scan", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({text, lang})
  });

  const data = await response.json();
  displayResult(data);
}

function displayResult(data) {
  const container = document.getElementById("scan-result");
  container.innerHTML = `
    <h3>Verdict: <span style="color:${data.verdict==='malicious'?'#e74c3c':'#27ae60'}">${data.verdict.toUpperCase()}</span></h3>
    <p><strong>Score:</strong> ${data.score}</p>
    <p><strong>Reasons:</strong> ${data.reasons.join(", ")}</p>
    ${data.tips?`<p><strong>Tips:</strong> ${data.tips.join(", ")}</p>`:""}
    ${data.ai_reason?`<p><strong>AI Insight:</strong> ${data.ai_reason}</p>`:""}
  `;
}
