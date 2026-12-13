"use strict";
const $ = (id) => document.getElementById(id);
const groups = [
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  "abcdefghijklmnopqrstuvwxyz",
  "0123456789",
  "!@#$%&*+-=?",
];
async function derive(pin, service, secret, length) {
  if (!/^[0-9]{6}$/.test(pin))
    throw new Error("Introduce un PIN de exactamente 6 cifras.");
  service = service.trim().toLowerCase().normalize("NFC");
  if (!service) throw new Error("Escribe el nombre del servicio o cuenta.");
  if (![16, 20, 24, 32].includes(length))
    throw new Error("Selecciona una longitud válida.");
  if (!globalThis.crypto?.subtle)
    throw new Error(
      "Este navegador no permite la generación segura. Abre la app en un navegador actualizado.",
    );
  const encoder = new TextEncoder();
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(JSON.stringify([pin, secret])),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations: 600000,
      salt: encoder.encode(JSON.stringify(["clave-v1", service, length])),
    },
    material,
    1024,
  );
  const bytes = new Uint8Array(bits);
  let position = 0;
  // Rejection sampling avoids bias when mapping bytes to characters.
  function pick(n) {
    const limit = 256 - (256 % n);
    while (position < bytes.length) {
      const b = bytes[position++];
      if (b < limit) return b % n;
    }
    throw new Error(
      "No se pudo completar la generación. Prueba con otro nombre de servicio.",
    );
  }
  const chars = groups.map((group) => group[pick(group.length)]),
    alphabet = groups.join("");
  while (chars.length < length) chars.push(alphabet[pick(alphabet.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = pick(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}
let revision = 0;
function resetResult() {
  revision++;
  $("password").value = "";
  $("password").type = "password";
  $("output").hidden = true;
  $("toggle").textContent = "Mostrar";
  $("toggle").setAttribute("aria-pressed", "false");
  $("status").textContent = "";
}
for (const id of ["pin", "service", "secret", "length"])
  $(id).addEventListener("input", resetResult);
$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  resetResult();
  const current = revision;
  $("generate").disabled = true;
  $("status").textContent = "Generando…";
  try {
    const password = await derive(
      $("pin").value,
      $("service").value,
      $("secret").value,
      Number($("length").value),
    );
    if (current !== revision) return;
    $("password").value = password;
    $("output").hidden = false;
    $("status").textContent = "Contraseña lista.";
  } catch (error) {
    if (current === revision) $("status").textContent = error.message;
  } finally {
    $("generate").disabled = false;
  }
});
$("toggle").onclick = () => {
  const visible = $("password").type === "password";
  $("password").type = visible ? "text" : "password";
  $("toggle").textContent = visible ? "Ocultar" : "Mostrar";
  $("toggle").setAttribute("aria-pressed", String(visible));
};
$("copy").onclick = async () => {
  try {
    if (!navigator.clipboard?.writeText) throw new Error();
    await navigator.clipboard.writeText($("password").value);
    $("status").textContent =
      "Copiada. El portapapeles conserva la contraseña hasta que copies otra cosa.";
  } catch {
    $("password").type = "text";
    $("toggle").textContent = "Ocultar";
    $("toggle").setAttribute("aria-pressed", "true");
    $("password").focus();
    $("password").select();
    $("status").textContent =
      "Seleccionada. Usa Ctrl+C o la opción Copiar del dispositivo.";
  }
};
$("clear").onclick = () => {
  $("form").reset();
  resetResult();
  $("pin").focus();
};
