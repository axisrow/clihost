// Disabled until a consent integration supplies both explicit opt-in and a sender.
(() => {
  const { origin, hostname } = location;
  if (window.cliHostAnalytics ||
      !["https://clihost.etopro.com", "https://clihost.axisrow.ru"].includes(origin) ||
      !["/", "/index.html"].includes(location.pathname) ||
      navigator.globalPrivacyControl || navigator.doNotTrack === "1") return;

  let send;
  let viewed = false;

  async function emit(event) {
    try {
      await send(event);
    } catch {
      // A failed adapter must never interrupt the landing or retry a click.
    }
  }

  window.cliHostAnalytics = {
    setConsent(granted, sender) {
      send = granted === true && typeof sender === "function" ? sender : null;
      if (send && !viewed) {
        viewed = true;
        emit({ name: "page_view", hostname });
      }
    }
  };

  // Bind to the existing links. Never forward the DOM event, URL or link text.
  function track(selector, cta) {
    document.querySelectorAll(selector).forEach(element => {
      const link = element.closest("a");
      if (!link) return;
      link.addEventListener("click", event => {
        if (send && event.isTrusted) emit({ name: "cta_click", hostname, cta });
      });
    });
  }
  track(".actions a.primary, a#waitlist", "waitlist");
  track(".actions a.self, a[data-i18n=install]", "quick_start");
  track("nav [data-i18n=docs]", "docs");
})();
