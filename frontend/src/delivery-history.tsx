import { Alert, Button, Stack, TextField, Typography } from "@mui/material";
import { useEffect, useState, type ReactNode } from "react";
import { fetchApi, readJson, RequestError, requestErrorText } from "./api";
import type { ViewDataMap } from "./contracts";
import { FieldsForm } from "./forms";
import { t } from "./i18n";
import { Panel, type Actions } from "./shared";

type Notifications = ViewDataMap["NotificationListView"];
type Summary = {
  pending: number;
  overdue: number;
  failing: number;
  oldest_seconds: number;
};
type Page<Row> = { rows: Row[]; next: string | null; summary: Summary | null };
type Props = { data: Notifications; ask: Actions["ask"] };

async function load<T>(path: string, signal: AbortSignal): Promise<T> {
  const response = await fetchApi(path, { signal });
  const result = await readJson(response);
  if (
    !result ||
    typeof result !== "object" ||
    Array.isArray(result) ||
    "redirect" in result ||
    response.redirected ||
    "view" in result
  )
    throw new RequestError("invalid_response");
  if (!response.ok || "error" in result)
    throw new RequestError(
      "error" in result ? String(result.error) : String(response.status),
    );
  return result as T;
}

export function DeliveryHistory<Row>({
  queue,
  data,
  legacy,
  statuses,
  children,
}: {
  queue: "account-sync" | "logout";
  data: Notifications;
  legacy: Row[];
  statuses: Record<string, [string, string]>;
  children: (rows: Row[], label: string) => ReactNode;
}) {
  const sync = queue === "account-sync";
  const supported = data.delivery_governance;
  const title = sync
    ? t(supported ? "账户同步通知" : "账户同步通知（最近 100 条）")
    : t(supported ? "应用注销通知" : "应用注销通知（最近 100 条）");
  const endpoint = `/dashboard/${queue}-deliveries`;
  const [filters, setFilters] = useState("");
  const [cursors, setCursors] = useState<string[]>([]);
  const [page, setPage] = useState<Page<Row>>();
  const [summary, setSummary] = useState<Summary>();
  // Cursor pages omit the summary. Only reuse it within the same dashboard snapshot.
  useEffect(() => setSummary(undefined), [data]);
  const [error, setError] = useState<{ cause: unknown }>();
  useEffect(() => {
    if (!supported) return;
    const controller = new AbortController();
    const params = new URLSearchParams(filters);
    const before = cursors.at(-1);
    if (before) params.set("before", before);
    setError(undefined);
    setPage(undefined);
    load<Page<Row>>(`${endpoint}?${params}`, controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return;
        if (
          !Array.isArray(result.rows) ||
          (result.next !== null && typeof result.next !== "string")
        )
          throw new RequestError("invalid_response");
        setPage(result);
        if (result.summary) setSummary(result.summary);
      })
      .catch((cause) => {
        if (!controller.signal.aborted) setError({ cause });
      });
    return () => controller.abort();
  }, [supported, data, endpoint, filters, cursors]);
  const rows = supported ? page?.rows : (legacy ?? []);
  return (
    <Panel
      title={title}
      action={
        supported && <Button onClick={() => setCursors([])}>{t("刷新")}</Button>
      }
    >
      {supported && (
        <Stack spacing={2} sx={{ mb: 2 }}>
          {summary && (
            <Alert
              severity={summary.overdue || summary.failing ? "warning" : "info"}
            >
              {t(
                "本队列全部客户端（不受筛选影响）：待投递 {{0}} 条，最老等待 {{1}} 秒，延迟超过 5 分钟 {{2}} 条，至少失败 3 次 {{3}} 条。",
                {
                  0: summary.pending,
                  1: summary.oldest_seconds,
                  2: summary.overdue,
                  3: summary.failing,
                },
              )}
            </Alert>
          )}
          <FieldsForm
            filters
            submitSize="small"
            label={t("查询")}
            fields={[
              { name: "client", label: t("客户端 ID（精确匹配）") },
              {
                name: "status",
                label: t("投递状态"),
                options: [
                  ["", t("全部")],
                  ...Object.entries(statuses).map(([key, [label]]) => [
                    key,
                    label,
                  ]),
                ],
              },
              { name: "from", label: t("开始时间"), type: "datetime-local" },
              {
                name: "to",
                label: t("结束时间"),
                type: "datetime-local",
                validate: (end, { from }) =>
                  from && end && String(from) > String(end)
                    ? "结束时间不能早于开始时间。"
                    : undefined,
              },
            ]}
            submit={async (values) => {
              const params = new URLSearchParams();
              for (const [k, v] of Object.entries(values)) {
                const value = String(v ?? "").trim();
                if (value)
                  params.set(
                    k,
                    k === "from" || k === "to"
                      ? new Date(value).toISOString()
                      : value,
                  );
              }
              setFilters(params.toString());
              setCursors([]);
            }}
          />
        </Stack>
      )}
      {supported && error ? (
        <Alert severity="error">{requestErrorText(error.cause)}</Alert>
      ) : !rows ? (
        <Typography role="status">{t("正在加载")}</Typography>
      ) : (
        children(rows, title)
      )}
      {supported && (
        <Stack direction="row" sx={{ justifyContent: "flex-end" }}>
          <Button
            disabled={!cursors.length}
            onClick={() => setCursors(cursors.slice(0, -1))}
          >
            {t("上一页")}
          </Button>
          <Button
            disabled={!page?.next}
            onClick={() => page?.next && setCursors([...cursors, page.next])}
          >
            {t("下一页")}
          </Button>
        </Stack>
      )}
    </Panel>
  );
}

type Preview = {
  client_id: string;
  revision: number;
  enabled: boolean;
  accounts: number;
  memberships: number;
  latest: {
    id: string;
    status: "accounts" | "memberships" | "completed" | "cancelled";
    accounts: number;
    memberships: number;
  } | null;
};

export function Resync({ data, ask }: Props) {
  const [client, setClient] = useState("");
  const [review, setReview] = useState<{ client: string; id: string }>();
  const [preview, setPreview] = useState<Preview>();
  const [error, setError] = useState<{ cause: unknown }>();
  useEffect(() => {
    if (!review) return;
    const controller = new AbortController();
    let timer: number | undefined;
    setError(undefined);
    setPreview(undefined);
    const { client } = review;
    async function update(clientId?: string) {
      const params = new URLSearchParams({
        client,
        progress: String(clientId !== undefined),
      });
      try {
        const result = await load<Preview>(
          `/dashboard/account-sync-resync?${params}`,
          controller.signal,
        );
        if (controller.signal.aborted) return;
        if (
          typeof result.client_id !== "string" ||
          !result.client_id ||
          !Number.isSafeInteger(result.revision) ||
          typeof result.enabled !== "boolean" ||
          (clientId === undefined &&
            (!Number.isSafeInteger(result.accounts) ||
              !Number.isSafeInteger(result.memberships)))
        )
          throw new RequestError("invalid_response");
        if (clientId !== undefined && result.client_id !== clientId) {
          setPreview(undefined);
          throw new RequestError("resync_unavailable");
        }
        setPreview((current) =>
          clientId !== undefined && current
            ? {
                ...current,
                latest: result.latest,
                enabled: current.revision === result.revision && result.enabled,
              }
            : result,
        );
        if (
          result.latest?.status === "accounts" ||
          result.latest?.status === "memberships"
        )
          timer = window.setTimeout(() => update(result.client_id), 5000);
      } catch (cause) {
        if (!controller.signal.aborted) setError({ cause });
      }
    }
    void update();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [review, data]);
  const latest = preview?.latest;
  const status = {
    accounts: t("正在安排账户同步"),
    memberships: t("正在安排租户成员同步"),
    completed: t("已完成入队"),
    cancelled: t("配置已变更，任务已取消"),
  };
  const scope = () =>
    t(
      "客户端 {{0}}：当前 {{1}} 个账户、{{2}} 条租户成员关系，包含已撤权的历史关系。按最新状态分批入队，不重放注销。入队不代表已送达。",
      {
        0: review?.client,
        1: preview?.accounts,
        2: preview?.memberships,
      },
    );
  return (
    <Panel title={t("重新同步当前状态")}>
      <Stack spacing={2}>
        <Stack
          component="form"
          direction={{ xs: "column", sm: "row" }}
          sx={{ alignItems: { sm: "flex-end" } }}
          spacing={2}
          onSubmit={(event) => {
            event.preventDefault();
            setReview({ client: client.trim(), id: crypto.randomUUID() });
          }}
        >
          <TextField
            size="small"
            sx={{ width: { sm: 320 }, maxWidth: "100%" }}
            label={t("重新同步客户端 ID")}
            value={client}
            onChange={(event) => {
              setClient(event.target.value);
              setReview(undefined);
              setPreview(undefined);
              setError(undefined);
            }}
          />
          <Button type="submit" disabled={!client.trim()}>
            {t("查看同步范围")}
          </Button>
        </Stack>
        {error && (
          <Alert severity="error">{requestErrorText(error.cause)}</Alert>
        )}
        {review && !preview && !error && (
          <Typography role="status">{t("正在加载")}</Typography>
        )}
        {latest && (
          <Alert severity={latest.status === "cancelled" ? "warning" : "info"}>
            {t(
              "最近任务 {{0}}：{{1}}。已入队 {{2}} 个账户、{{3}} 条成员关系。",
              {
                0: latest.id,
                1: status[latest.status],
                2: latest.accounts,
                3: latest.memberships,
              },
            )}
          </Alert>
        )}
        {review &&
          preview &&
          !error &&
          (!preview.enabled ? (
            <Alert severity="warning">
              {t(
                "请确认客户端已启用并配置账户同步回调，然后重新查看同步范围。",
              )}
            </Alert>
          ) : (
            <>
              <Typography>{scope()}</Typography>
              {latest?.status !== "accounts" &&
                latest?.status !== "memberships" &&
                latest?.id !== review.id && (
                  <Button
                    variant="contained"
                    sx={{ alignSelf: "flex-start" }}
                    onClick={() =>
                      ask(
                        "重新同步当前状态",
                        `/dashboard/clients/${encodeURIComponent(preview.client_id)}/resync`,
                        { request_id: review.id, revision: preview.revision },
                        scope,
                      )
                    }
                  >
                    {t("重新同步当前状态")}
                  </Button>
                )}
            </>
          ))}
      </Stack>
    </Panel>
  );
}
