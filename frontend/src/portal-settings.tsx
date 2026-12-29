import { useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  FormControlLabel,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { Heading, Panel, type Actions } from "./shared";
import { useAction } from "./use-action";
import { dateTimeInput } from "./api";
import { t } from "./i18n";
import type { PortalCategory, ViewDataMap } from "./contracts";
const categories = "/dashboard/portal/categories";
function CategoryForm({
  item,
  mutate,
  ask,
}: { item?: PortalCategory } & Pick<Actions, "mutate" | "ask">) {
  const [name, setName] = useState(item?.name ?? "");
  const [enabled, setEnabled] = useState(item?.enabled ?? true);
  const { run, error, busy } = useAction();
  const identity = { id: item?.id, revision: item?.revision ?? 0 };
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void run(() =>
          mutate(
            categories,
            { ...identity, action: "save", name, enabled },
            {
              onRefreshed: () => {
                if (!item) {
                  setName("");
                  setEnabled(true);
                }
              },
            },
          ),
        );
      }}
    >
      {error && <Alert severity="error">{error}</Alert>}
      <Stack
        direction={{ xs: "column", sm: "row" }}
        sx={{ gap: 1, alignItems: "center", my: 2 }}
      >
        <TextField
          fullWidth
          required
          label={t("分类名称")}
          value={name}
          onChange={(e) => setName(e.target.value)}
          slotProps={{ htmlInput: { maxLength: 40 } }}
        />
        <FormControlLabel
          label={t("启用")}
          sx={{ whiteSpace: "nowrap" }}
          control={
            <Checkbox
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
          }
        />
        <Button
          disabled={busy || !name.trim()}
          type="submit"
          variant="contained"
          sx={{ whiteSpace: "nowrap" }}
        >
          {t(item ? "保存" : "新建分类")}
        </Button>
        {item && (
          <Button
            color="error"
            sx={{ whiteSpace: "nowrap" }}
            disabled={busy}
            onClick={() =>
              ask(
                "删除分类",
                categories,
                { ...identity, action: "delete" },
                () =>
                  t("删除「{{0}}」后，关联的应用将归入未分类。", {
                    "0": item.name,
                  }),
              )
            }
          >
            {t("删除分类")}
          </Button>
        )}
      </Stack>
    </form>
  );
}
export function PortalCategories({
  data,
  mutate,
  ask,
}: { data: ViewDataMap["PortalCategoriesView"] } & Actions) {
  return (
    <>
      <Heading
        title={t("应用分类")}
        back="/dashboard/apps"
        description={t(
          "在应用详情的门户设置中分配分类。停用或删除分类后，应用将归入未分类。",
        )}
      />
      <Panel title={t("新建分类")}>
        <CategoryForm mutate={mutate} ask={ask} />
      </Panel>
      <Panel title={t("全部分类")}>
        {data.categories.length === 0 && (
          <Typography>{t("暂无记录。")}</Typography>
        )}
        {data.categories.map((item) => (
          <CategoryForm
            key={item.id + item.revision}
            item={item}
            mutate={mutate}
            ask={ask}
          />
        ))}
      </Panel>
    </>
  );
}

// The datetime-local control cannot represent the original offset or sub-ms
// precision. Preserve the server value independently for each untouched field.
function noticeInput(raw: string | null) {
  if (!raw) return "";
  const seconds = new Date(raw).getSeconds();
  return (
    dateTimeInput(raw) + (seconds ? `:${String(seconds).padStart(2, "0")}` : "")
  );
}

function noticeTimestamp(value: string, original: string | null) {
  if (original && value === noticeInput(original)) return original;
  return new Date(value).toISOString();
}

export function PortalSettings({
  data,
  mutate,
}: {
  data: ViewDataMap["PortalSettingsView"]["settings"];
  mutate: Actions["mutate"];
}) {
  const { run, error, busy } = useAction();
  const base = `/dashboard/apps/${data.id}`;
  const [category, setCategory] = useState(data.category_id ?? "");
  const unavailableCategory =
    !!category && !data.categories.some((c) => c.id === category);
  const invalidCategory = unavailableCategory && category !== data.category_id;
  const [client, setClient] = useState(data.launch_client_id ?? "");
  const invalid =
    !!data.clients && !!client && !data.clients.some((c) => c.id === client);
  const [notice, setNotice] = useState(data.notice ?? "");
  const [start, setStart] = useState(() => noticeInput(data.notice_from));
  const [end, setEnd] = useState(() => noticeInput(data.notice_until));
  return (
    <>
      <Heading title={t("门户设置")} description={data.name} back={base} />
      <Panel title={t("应用门户")}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (invalid || invalidCategory) return;
            void run(() =>
              mutate(`${base}/portal`, {
                revision: data.revision,
                category_id: category,
                launch_client_id: data.clients ? client : undefined,
                notice,
                notice_from: notice.trim()
                  ? noticeTimestamp(start, data.notice_from)
                  : "",
                notice_until: notice.trim()
                  ? noticeTimestamp(end, data.notice_until)
                  : "",
              }),
            );
          }}
        >
          <Stack sx={{ gap: 2 }}>
            {error && <Alert severity="error">{error}</Alert>}
            <TextField
              select
              label={t("应用分类")}
              value={category || "none"}
              error={invalidCategory}
              helperText={
                invalidCategory
                  ? t("所选分类已不可用，请重新选择。")
                  : undefined
              }
              onChange={(e) =>
                setCategory(e.target.value === "none" ? "" : e.target.value)
              }
            >
              <MenuItem value="none">{t("未分类")}</MenuItem>
              {unavailableCategory && (
                <MenuItem value={category} disabled>
                  {t(
                    invalidCategory
                      ? "所选分类已不可用，请重新选择。"
                      : "原分类已停用（保留关联）",
                  )}
                </MenuItem>
              )}
              {data.categories.map((c) => (
                <MenuItem key={c.id} value={c.id}>
                  {c.name}
                </MenuItem>
              ))}
            </TextField>
            {data.clients && (
              <TextField
                select
                label={t("空间登录入口")}
                value={client || "home"}
                onChange={(e) =>
                  setClient(e.target.value === "home" ? "" : e.target.value)
                }
                error={invalid}
                helperText={t(
                  "仅绑定支持 tenant_id 并会重新发起授权的客户端。选择应用主页不会传递空间。",
                )}
              >
                <MenuItem value="home">{t("应用主页")}</MenuItem>
                {invalid && (
                  <MenuItem disabled value={client}>
                    {t("原客户端已不可用，请重新选择。")}
                  </MenuItem>
                )}
                {data.clients.map((c) => (
                  <MenuItem key={c.id} value={c.id}>
                    {c.identifier} · {c.login_uri}
                  </MenuItem>
                ))}
              </TextField>
            )}
            <TextField
              label={t("维护公告")}
              multiline
              minRows={3}
              value={notice}
              onChange={(e) => setNotice(e.target.value)}
              helperText={t(
                "所有登录用户可见，最多 300 字。清空内容即可撤下公告。",
              )}
              slotProps={{ htmlInput: { maxLength: 300 } }}
            />
            <Stack direction={{ xs: "column", sm: "row" }} sx={{ gap: 2 }}>
              {(
                [
                  ["开始时间", start, setStart],
                  ["结束时间", end, setEnd],
                ] as const
              ).map(([label, value, set]) => (
                <TextField
                  key={label}
                  fullWidth
                  type="datetime-local"
                  required={!!notice.trim()}
                  value={value}
                  onChange={(e) => set(e.target.value)}
                  slotProps={{
                    inputLabel: { shrink: true },
                    htmlInput: { step: 1 },
                  }}
                  label={t(label)}
                />
              ))}
            </Stack>
            <Button
              type="submit"
              variant="contained"
              disabled={busy || invalid || invalidCategory}
            >
              {t("保存更改")}
            </Button>
          </Stack>
        </form>
      </Panel>
    </>
  );
}
