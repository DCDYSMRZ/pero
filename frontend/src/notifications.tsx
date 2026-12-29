import {
  Alert,
  Button,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useRevalidator, useSearchParams } from "react-router-dom";
import type { Delivery, ViewDataMap } from "./contracts";
import { date } from "./api";
import { DeliveryHistory, Resync } from "./delivery-history";
import { DataList, ListIdentity } from "./components/data-list";
import { Label } from "./components/label";
import { Heading, Panel, PaginationFooter, type Actions } from "./shared";
import { t, useLocale } from "./i18n";

const statuses: Record<
  string,
  [string, "success" | "info" | "warning" | "default"]
> = {
  queued: ["待投递", "info"],
  retrying: ["重试中", "warning"],
  delivered: ["发送服务已接收", "success"],
  expired: ["已过期", "default"],
  cancelled: ["已取消", "default"],
};
const errors: Record<string, string> = {
  smtp_delivery_failed: "SMTP 投递失败",
  notification_disabled: "发送渠道未配置",
  http_error: "发送服务拒绝请求",
  transport_error: "发送服务连接失败",
  timeout: "发送请求超时",
  invalid_payload: "通知内容格式不正确",
  invalid_recipient: "收件地址无效",
  invalid_message: "无法生成通知内容",
  smtp_invalid_from: "SMTP 发件地址无效",
  smtp_invalid_configuration: "SMTP 配置无效",
  smtp_not_configured: "SMTP 未配置",
  smtp_invalid_security: "SMTP 加密方式无效",
  smtp_missing_password: "SMTP 缺少认证密码",
  sms_invalid_configuration: "短信服务配置无效",
  sms_not_configured: "短信服务未配置",
  invalid_endpoint: "通知回调地址无效",
  database_error: "无法读取发送所需的数据",
  signing_unavailable: "通知签名暂不可用",
  delivery_failed: "通知投递失败",
};
const kinds: Record<string, string> = {
  verify_contact: "联系方式验证",
  reset_password: "密码重置",
  mfa_enabled: "启用双重验证",
  mfa_changed: "更换双重验证",
  mfa_recovery: "双重验证恢复",
  new_login: "登录成功提醒",
  password_changed: "密码已变更",
  password_reset_completed: "密码恢复已完成",
  admin_password_reset: "管理员重置密码",
  contact_changed: "联系方式已变更",
  identity_linked: "第三方身份已绑定",
  identity_unlinked: "第三方身份已解绑",
  enrollment: "注册与邀请",
  enrollment_rejected: "申请已拒绝",
  tenant_invitation: "组织邀请",
  app_access_expiring: "应用访问即将到期",
  sessions_revoked: "登录会话已撤销",
  "sync.requested": "请求同步",
  "membership.granted": "已授予应用访问资格",
  "membership.revoked": "已撤销应用访问资格",
  "account.updated": "账户资料已更新",
  "account.status_changed": "账户状态已变更",
  "account.deleted": "账户已注销",
  "tenant.membership.changed": "租户成员资格已变更",
};

function deliveryError(code: string | null) {
  if (!code) return "—";
  return t(Object.hasOwn(errors, code) ? errors[code] : "通知投递失败");
}

function statusLabel({ status }: Delivery) {
  const [label, tone] = Object.hasOwn(statuses, status)
    ? statuses[status]
    : (["未知状态", "default"] as const);
  return <Label color={tone}>{t(label)}</Label>;
}

export function Notifications({
  data,
  ask,
}: { data: ViewDataMap["NotificationListView"] } & Actions) {
  useLocale();
  const [params, setParams] = useSearchParams();
  const revalidator = useRevalidator();
  const kindColumn = {
    label: t("通知类型"),
    render: (row: Delivery & { kind: string }) => (
      <ListIdentity
        name={t(
          Object.hasOwn(kinds, row.kind) ? kinds[row.kind] : "未知通知类型",
        )}
        secondary={row.id}
      />
    ),
  };
  const statusColumns = [
    { label: t("投递状态"), render: statusLabel },
    { label: t("尝试次数"), render: (row: Delivery) => row.attempts },
  ];
  const clientColumns = [
    ...statusColumns,
    {
      label: t("最近结果"),
      render: (row: Delivery) => deliveryError(row.last_error),
    },
    { label: t("时间"), render: (row: Delivery) => date(row.created_at) },
  ];
  const retry =
    (
      queue: "notifications" | "logout-deliveries" | "account-sync-deliveries",
    ) =>
    (row: Delivery) => (
      <Button
        size="small"
        sx={{ whiteSpace: "nowrap" }}
        disabled={
          !row.can_retry || (queue === "notifications" && !data.enabled)
        }
        onClick={() =>
          ask(
            "立即重试",
            `/dashboard/${queue}/${row.id}/retry`,
            {},
            "立即调度原通知重试，沿用原幂等键和有效期。",
          )
        }
      >
        {t("立即重试")}
      </Button>
    );
  return (
    <>
      <Heading
        title={t("通知投递")}
        description={t(
          "查看近 30 天的投递记录；发送服务接收不代表收件人已收到。记录不含验证码、链接或完整收件地址。",
        )}
      />
      {!data.enabled && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          {t("邮件和短信服务未配置或配置无效，发送请求将返回 503。")}
        </Alert>
      )}
      <Alert
        severity={
          data.summary.overdue > 0 || data.summary.failing > 0
            ? "warning"
            : "info"
        }
        sx={{ mb: 3 }}
      >
        {t(
          "待投递 {{0}} 条，延迟超过 5 分钟 {{1}} 条，连续失败至少 3 次 {{2}} 条。",
          {
            "0": data.summary.pending,
            "1": data.summary.overdue,
            "2": data.summary.failing,
          },
        )}
      </Alert>
      <Panel
        title={t("投递记录")}
        action={
          <Stack
            direction="row"
            sx={{ alignItems: "flex-end", flexWrap: "wrap", gap: 2 }}
          >
            <Button
              color="inherit"
              disabled={revalidator.state !== "idle"}
              onClick={() => revalidator.revalidate()}
            >
              {t("刷新")}
            </Button>
            <TextField
              select
              size="small"
              label={t("投递状态")}
              value={params.get("status") || ""}
              sx={{ minWidth: 160 }}
              onChange={(e) => {
                const next = new URLSearchParams(params);
                e.target.value
                  ? next.set("status", e.target.value)
                  : next.delete("status");
                next.delete("page");
                setParams(next);
              }}
            >
              <MenuItem value="">{t("全部")}</MenuItem>
              {Object.entries(statuses).map(([value, [label]]) => (
                <MenuItem key={value} value={value}>
                  {t(label)}
                </MenuItem>
              ))}
            </TextField>
          </Stack>
        }
      >
        <DataList
          label={t("投递记录")}
          rows={data.rows}
          rowKey={(row) => row.id}
          columns={[
            kindColumn,
            {
              label: t("收件人"),
              render: (row) => (
                <ListIdentity
                  name={row.recipient}
                  secondary={t(
                    row.channel === "email"
                      ? "邮箱"
                      : row.channel === "phone"
                        ? "手机"
                        : "未知渠道",
                  )}
                />
              ),
            },
            ...statusColumns,
            {
              label: t("最近结果"),
              render: (row) =>
                `${deliveryError(row.last_error)}${row.http_status ? ` ${row.http_status}` : ""}`,
            },
            {
              label: t("时间"),
              render: (row) => (
                <>
                  {date(row.created_at)}
                  <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ display: "block" }}
                  >
                    {date(row.updated_at)}
                  </Typography>
                </>
              ),
            },
          ]}
          actions={retry("notifications")}
        />
        <PaginationFooter
          page={data.page}
          count={data.rows.length}
          totalPages={data.total_pages}
        />
      </Panel>
      {data.layout.admin_access?.super_admin && (
        <>
          {!data.delivery_governance && (
            <Alert severity="info" sx={{ mb: 2 }}>
              {t("升级服务端后可检索完整投递历史并重新同步当前状态。")}
            </Alert>
          )}
          <DeliveryHistory
            queue="logout"
            data={data}
            legacy={data.logout_rows}
            statuses={statuses}
          >
            {(rows, label) => (
              <DataList
                label={label}
                rows={rows}
                rowKey={(row) => row.id}
                columns={[
                  {
                    label: t("客户端"),
                    render: (row) => (
                      <ListIdentity name={row.identifier} secondary={row.id} />
                    ),
                  },
                  ...clientColumns,
                ]}
                actions={retry("logout-deliveries")}
              />
            )}
          </DeliveryHistory>
          <DeliveryHistory
            queue="account-sync"
            data={data}
            legacy={data.sync_rows}
            statuses={statuses}
          >
            {(rows, label) => (
              <DataList
                label={label}
                rows={rows}
                rowKey={(row) => row.id}
                columns={[
                  kindColumn,
                  { label: t("客户端"), render: (row) => row.identifier },
                  { label: t("用户 ID"), render: (row) => row.user_id },
                  ...clientColumns,
                ]}
                actions={retry("account-sync-deliveries")}
              />
            )}
          </DeliveryHistory>
          {data.delivery_governance && <Resync data={data} ask={ask} />}
        </>
      )}
    </>
  );
}
