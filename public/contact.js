// contact.js — sends the contact form with fetch() instead of a full page reload.
//
// If this file fails to load, the form STILL works: the browser falls back to a normal
// POST to /api/contact and the Worker redirects back to /?contact=sent#contact.
// That's called "progressive enhancement": JS makes it nicer, but isn't required.

(function () {
  const form = document.getElementById("contact-form");
  if (!form) return; // not on this page — do nothing

  const button = document.getElementById("contact-submit");
  const status = document.getElementById("contact-status");
  const buttonLabel = button.querySelector("span");
  const originalLabel = buttonLabel.textContent;

  // Show a message under the form. textContent (not innerHTML) so nothing in a
  // message can ever be interpreted as HTML — basic XSS hygiene.
  function showStatus(message, ok) {
    status.textContent = message;
    status.classList.remove("hidden", "text-green-600", "text-red-600");
    status.classList.add(ok ? "text-green-600" : "text-red-600");
  }

  function setSending(sending) {
    button.disabled = sending;
    buttonLabel.textContent = sending ? "Sending..." : originalLabel;
  }

  // Turnstile tokens are single-use. After any attempt, get a fresh one.
  function resetCaptcha() {
    if (window.turnstile) window.turnstile.reset();
  }

  // Handle the no-JavaScript fallback: the Worker redirected here with ?contact=sent or ?contact=error
  const flag = new URLSearchParams(window.location.search).get("contact");
  if (flag === "sent") showStatus("Message sent. Thanks — I'll get back to you.", true);
  if (flag === "error") showStatus("Something went wrong sending that. Please try again.", false);

  form.addEventListener("submit", async (event) => {
    // Stop the browser's normal "submit and reload the page" behaviour.
    // (The browser has already enforced required/minlength/maxlength before we get here.)
    event.preventDefault();

    const token = form.querySelector('[name="cf-turnstile-response"]');
    if (!token || !token.value) {
      showStatus("Please complete the CAPTCHA check first.", false);
      return;
    }

    setSending(true);

    try {
      const response = await fetch(form.action, {
        method: "POST",
        headers: { Accept: "application/json" }, // tells the Worker: answer in JSON, don't redirect
        body: new FormData(form),                // grabs every field with a name="" attribute
      });

      let result;
      try {
        result = await response.json();
      } catch {
        result = { ok: false, message: "Unexpected response from the server." };
      }

      showStatus(result.message, result.ok);
      if (result.ok) form.reset();
    } catch {
      // fetch() only throws on network failure (offline, DNS, blocked), not on 4xx/5xx
      showStatus("Couldn't reach the server. Check your connection and try again.", false);
    } finally {
      setSending(false);
      resetCaptcha();
    }
  });
})();
