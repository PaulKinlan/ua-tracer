// The owner's page for `/_fabric`: read and answer what visitors sent. No script, and everything a
// visitor wrote is escaped. `fabric.ts` checks who is asking before it calls this.

import { visibleText } from "./fabric.ts";
import { escapeHtml } from "./views.ts";

export const PR_STATUSES = ["open", "merged", "accepted", "closed"];
const MAX_FORM_BYTES = 64 * 1024;

interface PullRequest {
  id: number;
  base: string;
  note: string;
  changes_json: string;
  status: string;
  is_public: number;
  answer: string | null;
  created_at: number;
}

interface Message {
  id: number;
  conversation: string;
  role: string;
  body: string;
  created_at: number;
}

const STYLE = `
:root { color-scheme: light dark; }
body { font: 1rem/1.5 system-ui, sans-serif; max-width: 48rem; margin: 0 auto; padding: 1rem; }
article { border: 1px solid GrayText; border-radius: .5rem; padding: 1rem; margin: 1rem 0; }
h3 { margin: 0; overflow-wrap: anywhere; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; font-size: .875rem; margin: .5rem 0;
  max-height: 24rem; overflow: auto; }
form { display: grid; gap: .75rem; }
textarea, select, button { font: inherit; min-height: 2.75rem; box-sizing: border-box; }
textarea { width: 100%; }
.check { display: flex; gap: .5rem; align-items: center; min-height: 2.75rem; }
`;

const show = (text: string) => escapeHtml(visibleText(text));
const heading = (text: string) => show(text.trim().split(/\r?\n/)[0].slice(0, 120));
const when = (ms: number) => `${new Date(ms).toISOString().slice(0, 16)} UTC`;
const block = (label: string, body: string) =>
  `<p>${label}</p><pre tabindex="0" role="region" aria-label="${label}">${show(body)}</pre>`;

function changeHtml(change: { path: string; old?: string; new: string | null }): string {
  const { path, old, new: added } = change;
  const label = old === undefined ? "Whole file" : "New text";
  return `<details><summary>${show(path)}${added === null ? " (delete)" : ""}</summary>${
    old === undefined ? "" : block("Old text", old)
  }${added === null ? "" : block(label, added)}</details>`;
}

function pullHtml(pr: PullRequest): string {
  const options = PR_STATUSES.map(
    (s) => `<option${s === pr.status ? " selected" : ""}>${s}</option>`,
  );
  return `<article><h3>${pr.id}. ${heading(pr.note)}</h3>
<p>${when(pr.created_at)}, against ${show(pr.base)}</p>
<pre>${show(pr.note)}</pre>
${JSON.parse(pr.changes_json).map(changeHtml).join("")}
<form method="post"><input type="hidden" name="pr" value="${pr.id}">
<label>Status <select name="status">${options.join("")}</select></label>
<label>Answer to the sender <textarea name="answer" rows="3">${escapeHtml(pr.answer ?? "")}</textarea></label>
<label class="check"><input type="checkbox" name="public"${pr.is_public ? " checked" : ""}> List it publicly</label>
<button>Save</button></form></article>`;
}

function threadHtml(messages: Message[]): string {
  const said = messages.map(
    (m) =>
      `<p>${m.role === "owner" ? "You" : "Visitor"}, ${when(m.created_at)}</p><pre>${show(m.body)}</pre>`,
  );
  return `<article><h3>${heading(messages[0].body)}</h3>
${said.join("")}
<form method="post"><input type="hidden" name="conversation" value="${escapeHtml(messages[0].conversation)}">
<label>Reply <textarea name="text" rows="3" required></textarea></label>
<button>Send reply</button></form></article>`;
}

const plain = (body: string, status: number) =>
  new Response(`${body}\n`, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
  });

async function save(req: Request, db: D1Database, body: string, now: number): Promise<Response> {
  const form = new URLSearchParams(body);
  if (form.has("pr")) {
    const status = form.get("status") ?? "";
    if (!PR_STATUSES.includes(status)) return plain("No such status", 400);
    await db
      .prepare(
        `UPDATE fabric_pull_requests SET status = ?2, answer = ?3, is_public = ?4, updated_at = ?5
         WHERE id = ?1`,
      )
      .bind(
        Number(form.get("pr")),
        status,
        form.get("answer")?.trim() || null,
        form.has("public") ? 1 : 0,
        now,
      )
      .run();
  } else {
    const reply = form.get("text")?.trim();
    if (!reply) return plain("Write a reply", 400);
    await db
      .prepare(
        `INSERT INTO fabric_messages (conversation, role, body, ip_hash, created_at)
         SELECT ?1, 'owner', ?2, 'owner', ?3
         WHERE EXISTS (SELECT 1 FROM fabric_messages WHERE conversation = ?1)`,
      )
      .bind(form.get("conversation") ?? "", reply, now)
      .run();
  }
  return new Response(null, {
    status: 303,
    headers: { location: `${new URL(req.url).pathname}?saved`, "cache-control": "no-store" },
  });
}

/** The page, or the result of one of its forms. The caller has already authenticated the owner. */
export async function fabricOwnerPage(
  req: Request,
  db: D1Database,
  readBody: (req: Request, limit: number) => Promise<string | null>,
  now: number,
): Promise<Response> {
  const url = new URL(req.url);
  if (req.method === "POST") {
    // A browser sends saved credentials from any page, so the form must be this site's own.
    const origin = req.headers.get("origin");
    if (origin !== null && origin !== url.origin) return plain("Not from this site", 403);
    const body = await readBody(req, MAX_FORM_BYTES);
    return body === null ? plain("Too long", 413) : save(req, db, body, now);
  }

  const prs = await db
    .prepare("SELECT * FROM fabric_pull_requests ORDER BY status = 'open' DESC, id DESC LIMIT 50")
    .all<PullRequest>();
  const messages = await db
    .prepare(
      `SELECT * FROM fabric_messages WHERE conversation IN
         (SELECT conversation FROM fabric_messages GROUP BY conversation ORDER BY MAX(id) DESC LIMIT 50)
       ORDER BY id`,
    )
    .all<Message>();
  const threads = new Map<string, Message[]>();
  for (const m of messages.results) {
    threads.set(m.conversation, [...(threads.get(m.conversation) ?? []), m]);
  }
  // Conversations that wait for the owner first, then the newest.
  const last = (t: Message[]) => t[t.length - 1];
  const waiting = (t: Message[]) => (last(t).role === "visitor" ? 1 : 0);
  const inbox = [...threads.values()].sort(
    (x, y) => waiting(y) - waiting(x) || last(y).id - last(x).id,
  );
  const title = "Fabric inbox for ua-tracer";
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title><style>${STYLE}</style></head><body><main>
<h1>${title}</h1>
${url.searchParams.has("saved") ? '<p role="status">Saved.</p>' : ""}
<p>Strangers wrote everything below. Nothing here runs. Accepting a change does not apply it.</p>
<h2>Messages (${inbox.length})</h2>${inbox.map(threadHtml).join("") || "<p>None.</p>"}
<h2>Pull requests (${prs.results.length})</h2>${prs.results.map(pullHtml).join("") || "<p>None.</p>"}
</main></body></html>`,
    {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "content-security-policy":
          "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        "referrer-policy": "same-origin",
        "x-robots-tag": "noindex, nofollow",
      },
    },
  );
}
