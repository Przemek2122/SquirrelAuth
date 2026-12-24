// For a local run only (compose.yaml): delete this file in a copy that goes on a server. AI generated.
(() => {
  if (!["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)) return;

  const link = (text, href) => Object.assign(document.createElement("a"), { textContent: text, href, target: "_blank", rel: "noopener" });
  const row = (name, ...content) => {
    const item = document.createElement("li");
    item.append(Object.assign(document.createElement("strong"), { textContent: name }), ...content);
    return item;
  };
  const hint = text => Object.assign(document.createElement("code"), { textContent: text });

  const list = document.createElement("ul");
  list.append(
    row("Mails", link("Mailpit", "http://localhost:8025")),
    // Adminer is optional (profile "debug"), so the link works only after the command below it
    row("Database", link("Adminer", "http://localhost:8081/?pgsql=postgres&username=myuser&db=mydatabase"),
      hint("docker compose --profile debug up -d adminer"), "Password: secret"),
    row("Redis", hint("docker compose exec redis redis-cli")),
  );
  const panel = document.createElement("aside");
  panel.id = "debug-info";
  panel.setAttribute("aria-label", "Debug info");
  panel.hidden = true;
  panel.append(list);

  // The last entry of the menu; a click shows the panel under the menu
  const button = Object.assign(document.createElement("button"), { type: "button", textContent: "Debug info" });
  button.setAttribute("aria-expanded", "false");
  button.setAttribute("aria-controls", panel.id);
  button.onclick = () => {
    panel.hidden = !panel.hidden;
    button.setAttribute("aria-expanded", String(!panel.hidden));
  };
  const menu = document.querySelector("nav");
  menu.append(button);
  menu.after(panel);
})();
