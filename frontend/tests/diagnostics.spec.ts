import { expect, test } from "@playwright/test";

const path = "/dashboard/apps/app/integration";
const personal = { id: "mine", name: "Me", kind: "personal", role: "owner" };
const org = {
  id: "team",
  name: "Studio",
  kind: "organization",
  role: "member",
};
const data = {
  layout: {
    user_name: "Member",
    user_username: "member",
    can_access_dashboard: true,
    admin_access: {
      super_admin: true,
      revision: 0,
      global_permissions: [],
      app_grants: [],
    },
  },
  csrf_token: "csrf",
  app: { id: "app", name: "Application", system: false },
  clients: ["one", "two"].map((id) => ({
    id,
    identifier: id,
    type: "public",
    redirect_uris: [],
    scopes: ["openid"],
    grant_types: ["authorization_code"],
  })),
  selected_client: "one",
  issuer: "https://issuer.example",
  callback_uri: "https://issuer.example/oauth2/diagnostic/callback",
  checks: [],
  test: "",
  test_ready: false,
  test_success: false,
  error: "",
};

test("diagnostics select a workspace, isolate late results, and preserve legacy mode", async ({
  page,
}) => {
  let tenants: (typeof org)[] | undefined = [personal, org];
  const { promise: blocked, resolve: release } = Promise.withResolvers<void>();
  const { promise: nextPage, resolve: resume } = Promise.withResolvers<void>();
  await page.route("**/*", async (route) => {
    const req = route.request();
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    const client = new URL(req.url()).searchParams.get("client") || "one";
    const view = {
      ...data,
      selected_client: client,
      diagnostic_tenants: tenants,
    };
    if (req.method() === "POST") {
      await blocked;
      const target = new URLSearchParams(req.postData()!).get("client_id");
      if (target === "one")
        return route.fulfill({ json: { redirect: "/sso/consent" } });
      return route.fulfill({
        json: {
          view: "IntegrationView",
          data: {
            ...view,
            selected_client: target,
            test_success: true,
            test_tenant_id: "team",
          },
        },
      });
    }
    if (client === "two") await nextPage;
    return route.fulfill({ json: { view: "IntegrationView", data: view } });
  });
  await page.goto(path);
  const choose = page.getByRole("combobox", { name: /诊断空间/ });
  const start = page.getByRole("button", { name: "开始测试登录" });
  await expect(start).toBeDisabled();
  await choose.click();
  await page.getByRole("option", { name: /Studio/ }).click();
  const started = page.waitForRequest((req) => req.method() === "POST");
  await start.click();
  expect(
    new URLSearchParams((await started).postData()!).get("tenant_id"),
  ).toBe("team");
  await page.getByRole("combobox", { name: "OAuth 客户端" }).click();
  const switching = page.waitForRequest((req) =>
    req.url().includes("client=two"),
  );
  await page.getByRole("option", { name: "two" }).click();
  await switching;
  const completed = page.waitForResponse(
    (response) => response.request().method() === "POST",
  );
  release();
  await (await completed).finished();
  resume();
  await expect(page).toHaveURL(/client=two/);
  await expect(start).toBeDisabled();
  await expect(choose).not.toContainText("Studio");
  await expect(page.getByText(/诊断成功/)).toHaveCount(0);
  tenants = [org];
  await page.reload();
  await expect(choose).toContainText("Studio");
  await start.click();
  await expect(page.getByText(/已验证空间/)).toContainText("Studio");
  tenants = [];
  await page.reload();
  await expect(page.getByRole("link", { name: "检查应用成员" })).toBeVisible();
  await expect(start).toHaveCount(0);
  tenants = undefined;
  await page.reload();
  await expect(page.getByText(/升级服务端/)).toBeVisible();
  await expect(choose).toHaveCount(0);
  const legacy = page.waitForRequest((req) => req.method() === "POST");
  await start.click();
  expect(new URLSearchParams((await legacy).postData()!).has("tenant_id")).toBe(
    false,
  );
});

test("refreshing the default client clears the previous diagnostic workspace", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 780 });
  await page.addInitScript(() => localStorage.setItem("pero.lang", "en"));
  await page.route(
    /\/(account\/messages\/summary|dashboard\/pending-approvals)$/,
    (route) => route.fulfill({ json: { data: { unread_count: 0 } } }),
  );
  let selected = "one";
  const { promise: blocked, resolve: release } = Promise.withResolvers<void>();
  await page.route(`**${path}`, async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    const posting = route.request().method() === "POST";
    const view = {
      ...data,
      selected_client: posting ? "one" : selected,
      diagnostic_tenants: [personal, org],
    };
    if (posting) await blocked;
    return route.fulfill({ json: { view: "IntegrationView", data: view } });
  });
  await page.goto(path);
  const workspace = page.getByRole("combobox", {
    name: /Diagnostic workspace/,
  });
  await workspace.click();
  await page.getByRole("option", { name: /Studio/ }).click();
  const start = page.getByRole("button", { name: "Start test login" });
  const started = page.waitForRequest((req) => req.method() === "POST");
  await start.click();
  await started;
  selected = "two";
  await page.getByRole("button", { name: "Refresh client list" }).click();
  await expect(
    page.getByRole("combobox").filter({ hasText: "two" }),
  ).toBeVisible();
  await expect(workspace).not.toContainText("Studio");
  await expect(start).toBeDisabled();
  const response = page.waitForResponse(
    (res) => res.request().method() === "POST",
  );
  release();
  await (await response).finished();
  await workspace.click();
  await page.getByRole("option", { name: /Studio/ }).click();
  await expect(
    page.getByRole("combobox").filter({ hasText: "two" }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(375);
});
