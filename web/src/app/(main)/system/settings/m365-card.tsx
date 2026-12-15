"use client";

import * as React from "react";

import { CloudIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { M365Config } from "@/lib/types";

// Microsoft 365 connector (DFIRIA): the app registration in the client's tenant.
// The private key is sent once and stored encrypted; the server never returns it,
// so an empty key field keeps the stored one.
export function M365Card() {
  const [cfg, setCfg] = React.useState<M365Config | null>(null);
  const [tenant, setTenant] = React.useState("");
  const [client, setClient] = React.useState("");
  const [cert, setCert] = React.useState("");
  const [key, setKey] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .m365Config()
      .then((c) => {
        setCfg(c);
        setTenant(c.tenant_id);
        setClient(c.client_id);
      })
      .catch((e) => toast.error((e as Error).message));
  }, []);

  React.useEffect(load, [load]);

  async function save() {
    setBusy(true);
    try {
      const c = await api.saveM365Config({ tenant_id: tenant, client_id: client, certificate: cert, private_key: key });
      setCfg(c);
      setCert("");
      setKey("");
      toast.success(t("Microsoft 365 connector saved"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function test() {
    setBusy(true);
    try {
      const r = await api.testM365Config();
      if (r.ok) toast.success(t("Connection OK: the tenant accepted the app and its certificate"));
      else toast.error(r.error ?? t("Connection failed"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!window.confirm(t("Delete the Microsoft 365 connector configuration, private key included?"))) return;
    setBusy(true);
    try {
      await api.deleteM365Config();
      setCert("");
      setKey("");
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const certNeeded = !cfg?.certificate;
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <CloudIcon className="size-4" />
          {t("Microsoft 365")}
          {cfg?.configured ? (
            <Badge variant="secondary">{t("Configured")}</Badge>
          ) : (
            <Badge variant="outline">{t("Not configured")}</Badge>
          )}
        </CardTitle>
        <CardDescription>
          {t(
            "Read-only collection of Microsoft 365 logs (Purview audit, Entra sign-ins, inbox rules, message trace, alerts) through an app registration in the client's tenant, authenticated with a certificate. No permission that reads mail or file content is used. See docs/dfiria/m365-connector.md for the set-up.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="space-y-1.5">
          <Label htmlFor="m365-tenant">{t("Directory (tenant) ID")}</Label>
          <Input id="m365-tenant" value={tenant} onChange={(e) => setTenant(e.target.value)} autoComplete="off" />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="m365-client">{t("Application (client) ID")}</Label>
          <Input id="m365-client" value={client} onChange={(e) => setClient(e.target.value)} autoComplete="off" />
        </div>
        {cfg?.certificate && (
          <p className="text-muted-foreground text-xs">
            {t("Stored certificate: {subject}, expires {date}, thumbprint {thumb}", {
              subject: cfg.certificate.subject,
              date: new Date(cfg.certificate.not_after).toLocaleDateString(),
              thumb: cfg.certificate.sha1_thumbprint,
            })}
          </p>
        )}
        <div className="space-y-1.5">
          <Label htmlFor="m365-cert">{t("Certificate (PEM)")}</Label>
          <Textarea
            id="m365-cert"
            value={cert}
            onChange={(e) => setCert(e.target.value)}
            placeholder={certNeeded ? "-----BEGIN CERTIFICATE-----" : t("Leave empty to keep the stored certificate")}
            className="font-mono text-xs"
            rows={3}
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="m365-key">{t("Private key (PEM, unencrypted)")}</Label>
          <Textarea
            id="m365-key"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder={
              cfg?.private_key_set ? t("A key is stored. Leave empty to keep it") : "-----BEGIN PRIVATE KEY-----"
            }
            className="font-mono text-xs"
            rows={3}
            autoComplete="off"
          />
          <p className="text-muted-foreground text-xs">
            {t("Stored encrypted and never shown again. Use a certificate created for this engagement only.")}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={save} disabled={busy || !tenant || !client || (certNeeded && !cert)}>
            {t("Save")}
          </Button>
          <Button size="sm" variant="outline" onClick={test} disabled={busy || !cfg?.configured}>
            {t("Test connection")}
          </Button>
          {(cfg?.configured || cfg?.private_key_set) && (
            <Button size="sm" variant="ghost" onClick={remove} disabled={busy}>
              {t("Delete")}
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
