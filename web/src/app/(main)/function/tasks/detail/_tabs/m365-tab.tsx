"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { type ClientAccess, M365_SOURCES, type M365Authorization, type M365Collection } from "@/lib/types";

const SOURCE_LABELS: Record<string, string> = {
  audit: t("Purview audit (files, sharing, mail, rules)"),
  signins: t("Entra sign-ins"),
  signins_noninteractive: t("Entra non-interactive sign-ins"),
  directory_audits: t("Entra directory audits"),
  inbox_rules: t("Inbox rules (current)"),
  message_trace: t("Message trace (sent mail, metadata)"),
  alerts: t("Defender / Purview alerts"),
};

function day(s: string) {
  return s ? s.slice(0, 10) : "";
}

// Microsoft 365 tab (DFIRIA): the operator records the authorization (who
// authorized it, custodians, date range) that bounds every collection, can start
// one, and follows the collections the agents or the operator started.
export function M365Tab({ taskId, accesses }: { taskId: string; accesses: ClientAccess[] }) {
  const [accessId, setAccessId] = React.useState<number>(accesses[0]?.id ?? 0);
  const [auth, setAuth] = React.useState<M365Authorization | null | undefined>(undefined);
  const [collections, setCollections] = React.useState<M365Collection[]>([]);
  const [custodians, setCustodians] = React.useState("");
  const [from, setFrom] = React.useState("");
  const [to, setTo] = React.useState("");
  const [by, setBy] = React.useState("");
  const [basis, setBasis] = React.useState("");
  const [upn, setUpn] = React.useState("");
  const [cFrom, setCFrom] = React.useState("");
  const [cTo, setCTo] = React.useState("");
  const [sources, setSources] = React.useState<string[]>([...M365_SOURCES]);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .m365Authorization(taskId)
      .then((a) => {
        setAuth(a);
        if (a) {
          setCustodians(a.custodians.join("\n"));
          setFrom(day(a.from));
          setTo(day(a.to));
          setBy(a.authorized_by);
          setBasis(a.legal_basis);
          setUpn((u) => u || a.custodians[0] || "");
          setCFrom((v) => v || day(a.from));
          setCTo((v) => v || day(a.to));
        }
      })
      .catch((e) => toast.error((e as Error).message));
    api
      .m365Collections(taskId)
      .then(setCollections)
      .catch(() => {
        // the list refreshes on the next poll
      });
  }, [taskId]);

  React.useEffect(() => {
    load();
    return setVisibleInterval(() => {
      api
        .m365Collections(taskId)
        .then(setCollections)
        .catch(() => {
          // the list refreshes on the next poll
        });
    }, 15000);
  }, [load, taskId]);

  async function saveAuth() {
    setBusy(true);
    try {
      const list = custodians
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api.saveM365Authorization(taskId, {
        custodians: list,
        from,
        to,
        authorized_by: by,
        legal_basis: basis,
      });
      toast.success(t("Authorization recorded"));
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function withdraw() {
    if (!window.confirm(t("Withdraw the authorization? Collections already made stay as evidence."))) return;
    setBusy(true);
    try {
      await api.deleteM365Authorization(taskId);
      setAuth(null);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function start() {
    setBusy(true);
    try {
      await api.startM365Collection(taskId, { access_id: accessId, upn, from: cFrom, to: cTo, sources });
      toast.success(t("Collection started"));
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function toggle(src: string, on: boolean) {
    setSources((prev) => (on ? [...prev, src] : prev.filter((s) => s !== src)));
  }

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Authorization")}</CardTitle>
          <CardDescription>
            {t(
              "Nothing is collected until the authorization is recorded. The connector only accepts these accounts and dates. The client confirms the legal basis and proportionality; DFIRIA records who authorized what.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor="m365-custodians">{t("Custodian accounts (one per line)")}</Label>
            <Textarea
              id="m365-custodians"
              value={custodians}
              onChange={(e) => setCustodians(e.target.value)}
              placeholder="name@contoso.com"
              rows={2}
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="m365-from">{t("From")}</Label>
              <Input id="m365-from" type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="m365-to">{t("To")}</Label>
              <Input id="m365-to" type="date" value={to} onChange={(e) => setTo(e.target.value)} />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="m365-by">{t("Authorized by")}</Label>
            <Input
              id="m365-by"
              value={by}
              onChange={(e) => setBy(e.target.value)}
              placeholder={t("e.g. Client legal department, Jane Doe")}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="m365-basis">{t("Legal basis or reference")}</Label>
            <Input id="m365-basis" value={basis} onChange={(e) => setBasis(e.target.value)} />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={saveAuth} disabled={busy || !custodians.trim() || !from || !to || !by.trim()}>
              {auth ? t("Update authorization") : t("Record authorization")}
            </Button>
            {auth && (
              <Button size="sm" variant="ghost" onClick={withdraw} disabled={busy}>
                {t("Withdraw")}
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("New collection")}</CardTitle>
          <CardDescription>
            {t(
              "Agents start collections with m365_collect; you can start one here too. Entra sign-ins only go back 30 days.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {accesses.length > 1 && (
            <div className="space-y-1.5">
              <Label>{t("Access")}</Label>
              <Select value={String(accessId)} onValueChange={(v) => setAccessId(Number(v))}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {accesses.map((a) => (
                    <SelectItem key={a.id} value={String(a.id)}>
                      {a.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
          <div className="space-y-1.5">
            <Label htmlFor="m365-upn">{t("Account")}</Label>
            <Input id="m365-upn" value={upn} onChange={(e) => setUpn(e.target.value)} disabled={!auth} />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="m365-cfrom">{t("From")}</Label>
              <Input
                id="m365-cfrom"
                type="date"
                value={cFrom}
                onChange={(e) => setCFrom(e.target.value)}
                disabled={!auth}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="m365-cto">{t("To")}</Label>
              <Input id="m365-cto" type="date" value={cTo} onChange={(e) => setCTo(e.target.value)} disabled={!auth} />
            </div>
          </div>
          <div className="space-y-1.5">
            {M365_SOURCES.map((src) => (
              <div key={src} className="flex items-center gap-2">
                <Checkbox
                  id={`m365-src-${src}`}
                  checked={sources.includes(src)}
                  onCheckedChange={(v) => toggle(src, v === true)}
                  disabled={!auth}
                />
                <Label htmlFor={`m365-src-${src}`} className="font-normal text-sm">
                  {SOURCE_LABELS[src]}
                </Label>
              </div>
            ))}
          </div>
          <Button
            size="sm"
            onClick={start}
            disabled={busy || !auth || !accessId || !upn || !cFrom || !cTo || sources.length === 0}
          >
            {t("Start collection")}
          </Button>
        </CardContent>
      </Card>

      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="text-base">{t("Collections")}</CardTitle>
          <CardDescription>
            {t(
              "Files are in the task's evidence/m365 folder, read-only for the agents, with manifest.json and SHA256SUMS.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {collections.length === 0 && <p className="text-muted-foreground text-sm">{t("No collections yet")}</p>}
          {collections.map((c) => (
            <div key={c.id} className="space-y-2 rounded-lg border p-3">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="font-medium">#{c.id}</span>
                <span>{c.upn}</span>
                <span className="text-muted-foreground">
                  {day(c.from)} → {day(c.to)}
                </span>
                <Badge variant={c.status === "done" ? "secondary" : c.status === "running" ? "outline" : "destructive"}>
                  {c.status}
                </Badge>
                <span className="text-muted-foreground text-xs">
                  {t("by {who}", { who: c.requested_by || "—" })} · {c.dir}
                </span>
              </div>
              {c.progress && <p className="text-muted-foreground text-xs">{c.progress}</p>}
              {c.error && <p className="text-destructive text-xs">{c.error}</p>}
              {c.manifest?.sources && (
                <ul className="grid gap-1 text-xs sm:grid-cols-2">
                  {c.manifest.sources.map((s) => (
                    <li key={s.source} className="flex items-center gap-2">
                      <Badge
                        variant={s.status === "ok" ? "secondary" : s.status === "empty" ? "outline" : "destructive"}
                      >
                        {s.status}
                      </Badge>
                      <span>{SOURCE_LABELS[s.source] ?? s.source}</span>
                      <span className="text-muted-foreground">{t("{count} records", { count: s.records })}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
