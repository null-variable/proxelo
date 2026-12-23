// The console's main path: first-owner setup, sign-in, creating resources
// in a change set, validating and applying it, the revision history and a
// rollback, and the import dialog's report.
import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import { TOKEN_FILE } from "./global-setup";

const OWNER = { name: "owner", password: "correct-horse-battery-staple" };

test.describe.configure({ mode: "serial" });

async function login(page: Page) {
  await page.goto("/");
  await page.getByLabel("Name").fill(OWNER.name);
  await page.getByLabel("Password").fill(OWNER.password);
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
}

/** Opens the editor of a new resource of `kind`, saves the raw JSON `doc`. */
async function create(page: Page, kind: string, button: string, doc: object) {
  await page.goto(`/${kind}`);
  await page.getByRole("button", { name: button }).click();
  await page.getByRole("tab", { name: "Raw JSON" }).click();
  await page.getByLabel("Resource JSON").fill(JSON.stringify(doc, null, 2));
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByText(/saved/).first()).toBeVisible();
  await expect(page).not.toHaveURL(/\/new$/);
}

/** Reviews, validates and applies the active change set without commit-confirm. */
async function applyActive(page: Page, message: string, items: number) {
  await page.getByRole("link", { name: "Review and apply" }).click();
  await expect(page.getByRole("heading", { name: message })).toBeVisible();
  await expect(page.getByRole("tab", { name: `Resources (${items})` })).toBeVisible();
  await page.getByRole("button", { name: "Validate" }).click();
  await expect(page.getByText("The change set compiles")).toBeVisible();
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Apply change set" });
  await dialog.getByRole("switch", { name: "Commit-confirm" }).click();
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(page).toHaveURL(/\/changes\?tab=revisions/);
}

test("first owner setup", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel(/setup token/i).fill(readFileSync(TOKEN_FILE, "utf8").trim());
  await page.getByLabel("Name").fill(OWNER.name);
  await page.getByLabel("Password").fill(OWNER.password);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
});

test("a wrong password is refused", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Name").fill(OWNER.name);
  await page.getByLabel("Password").fill("not-the-password-at-all");
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" })).toHaveCount(0);
});

test("resources go into a change set, apply and roll back", async ({ page }) => {
  await login(page);

  // The first edit asks for a change set.
  await page.goto("/listeners");
  await page.getByRole("button", { name: "Create listener" }).click();
  const dialog = page.getByRole("dialog", { name: "New change set" });
  await dialog.getByLabel("Message").fill("e2e site");
  await dialog.getByRole("button", { name: "Create" }).click();
  await page.getByRole("tab", { name: "Raw JSON" }).click();
  await page.getByLabel("Resource JSON").fill(JSON.stringify({ name: "e2e-http", spec: { address: "127.0.0.1:19580" } }));
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByText(/saved/).first()).toBeVisible();
  const listener = page.url().split("/").pop()!;

  await create(page, "routes", "Create route", {
    name: "e2e-root",
    spec: { match: { path: { type: "prefix", value: "/" } }, action: { type: "return", return: { status: 200, text: "ok" } } },
  });
  const route = page.url().split("/").pop()!;
  await create(page, "sites", "Create site", {
    name: "e2e-site",
    spec: { listeners: [listener], hostnames: [{ type: "exact", value: "e2e.example.com" }], routes: [route] },
  });

  await applyActive(page, "e2e site", 3);
  const rows = page.locator("table.data-table tbody tr");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("confirmed");

  // A second change set edits the route.
  await page.goto(`/routes/${route}`);
  await page.getByLabel("Description").fill("edited");
  await page.getByRole("button", { name: "Save to change set" }).click();
  const second = page.getByRole("dialog", { name: "New change set" });
  await second.getByLabel("Message").fill("e2e edit");
  await second.getByRole("button", { name: "Create" }).click();
  await expect(page.getByText(/saved/).first()).toBeVisible();
  await applyActive(page, "e2e edit", 1);
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText("e2e edit");

  // Rolling back to the first revision drops the edit in a new revision.
  await rows.last().getByRole("button", { name: "Roll back to this" }).click();
  await page.getByRole("dialog", { name: "Roll back to revision 1" }).getByRole("button", { name: "Roll back" }).click();
  await expect(page.getByText("Rolled back to revision 1")).toBeVisible();
  await expect(rows).toHaveCount(3);
  await page.goto(`/routes/${route}`);
  await expect(page.getByLabel("Description")).toHaveValue("");
  await page.goto("/sites");
  await expect(page.getByRole("link", { name: "e2e-site" })).toBeVisible();
});

test("a Caddyfile import previews its report", async ({ page }) => {
  await login(page);
  await page.goto("/changes");
  await page.getByRole("button", { name: "Import nginx or Caddy config" }).click();
  const dialog = page.getByRole("dialog", { name: "Import configuration" });
  await dialog.getByRole("tab", { name: "Caddy" }).click();
  await dialog.getByLabel("Caddyfile").fill("e2e.example.com {\n\treverse_proxy 127.0.0.1:8080\n\ttemplates\n}\n");
  await dialog.getByRole("button", { name: "Preview report" }).click();
  await expect(dialog.getByRole("button", { name: /Converted/ }).first()).toBeVisible();
  // templates is not supported and is listed.
  await expect(dialog.getByRole("cell", { name: "templates", exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toHaveCount(0);
});

test("every console page renders without an error", async ({ page }) => {
  await login(page);
  const nav = page.getByRole("navigation", { name: "Main" });
  const pages = await nav.getByRole("link").evaluateAll((ls) => ls.map((l) => l.getAttribute("href")!));
  expect(pages.length).toBeGreaterThan(10);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  for (const href of pages) {
    await page.goto(href);
    await expect(page.getByRole("heading", { level: 1 }), href).toBeVisible();
    await expect(page.locator(".banner--danger"), href).toHaveCount(0);
  }
  expect(errors).toEqual([]);
});

test("logging out returns to the sign-in page", async ({ page }) => {
  await login(page);
  await page.getByRole("button", { name: "Log out" }).first().click();
  await expect(page.getByRole("button", { name: "Log in" })).toBeVisible();
});
