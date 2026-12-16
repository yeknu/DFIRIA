"use client";

import * as React from "react";

import { KeyRoundIcon, PlusIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AccessTemplate, AccessUsage, Client, ClientAccess, LLMProfile } from "@/lib/types";

type ClientDraft = { name: string; domains: string; models: number[]; notes: string };

const emptyDraft: ClientDraft = { name: "", domains: "", models: [], notes: "" };

function draftOf(c: Client): ClientDraft {
  return { name: c.name, domains: c.domains.join("\n"), models: c.allowed_llm_profile_ids, notes: c.notes };
}

function draftBody(d: ClientDraft) {
  return {
    name: d.name,
    domains: d.domains
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean),
    allowed_llm_profile_ids: d.models,
    notes: d.notes,
  };
}

// Clients and accesses (DFIRIA): each client groups the accesses to its
// infrastructure. An access belongs to one client only and can only be granted
// to that client's tasks; its secret fields are stored encrypted and never
// shown again.
export default function AccessesPage() {
  const [clients, setClients] = React.useState<Client[]>([]);
  const [templates, setTemplates] = React.useState<AccessTemplate[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [selected, setSelected] = React.useState<number | "new" | null>(null);
  const [draft, setDraft] = React.useState<ClientDraft>(emptyDraft);
  const [accesses, setAccesses] = React.useState<ClientAccess[]>([]);
  const [busy, setBusy] = React.useState(false);

  const loadClients = React.useCallback(() => {
    api
      .clients()
      .then(setClients)
      .catch((e) => toast.error((e as Error).message));
  }, []);

  React.useEffect(() => {
    loadClients();
    api
      .accessTemplates()
      .then(setTemplates)
      .catch(() => setTemplates([]));
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, [loadClients]);

  const loadAccesses = React.useCallback((clientId: number) => {
    api
      .accesses(clientId)
      .then(setAccesses)
      .catch((e) => toast.error((e as Error).message));
  }, []);

  function pick(id: number | "new") {
    setSelected(id);
    if (id === "new") {
      setDraft(emptyDraft);
      setAccesses([]);
      return;
    }
    const c = clients.find((x) => x.id === id);
    if (c) setDraft(draftOf(c));
    loadAccesses(id);
  }

  async function saveClient() {
    setBusy(true);
    try {
      const body = draftBody(draft);
      const c = selected === "new" ? await api.createClient(body) : await api.updateClient(selected as number, body);
      toast.success(t("Client saved"));
      loadClients();
      setSelected(c.id);
      setDraft(draftOf(c));
      loadAccesses(c.id);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const current = typeof selected === "number" ? clients.find((c) => c.id === selected) : undefined;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("Clients and accesses")}</h1>
        <p className="text-muted-foreground text-sm">
          {t(
            "Each access belongs to one client and can only be granted to that client's tasks. Agents see what an access is, never its credentials.",
          )}
        </p>
      </div>
      <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("Clients")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1">
            {clients.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => pick(c.id)}
                className={`flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left text-sm hover:bg-muted ${
                  selected === c.id ? "bg-muted font-medium" : ""
                }`}
              >
                <span className="truncate">{c.name}</span>
                <Badge variant="outline">{c.access_count}</Badge>
              </button>
            ))}
            <Button size="sm" variant="outline" className="mt-2 w-full" onClick={() => pick("new")}>
              <PlusIcon className="size-4" />
              {t("New client")}
            </Button>
          </CardContent>
        </Card>

        {selected === null ? (
          <Card>
            <CardContent className="py-10 text-center text-muted-foreground text-sm">
              {t("Select a client or create one.")}
            </CardContent>
          </Card>
        ) : (
          <div className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">
                  {selected === "new" ? t("New client") : (current?.name ?? "")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "Domains: accounts outside them are refused by the accesses. Approved models: the LLM profiles allowed to process this client's data; the client's tasks can only use these.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="space-y-1.5">
                  <Label htmlFor="client-name">{t("Name")}</Label>
                  <Input
                    id="client-name"
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="client-domains">{t("Domains (one per line)")}</Label>
                  <Textarea
                    id="client-domains"
                    rows={2}
                    placeholder="contoso.com"
                    value={draft.domains}
                    onChange={(e) => setDraft({ ...draft, domains: e.target.value })}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("Approved models for this client's data")}</Label>
                  {profiles.length === 0 && (
                    <p className="text-muted-foreground text-xs">
                      {t("No LLM profiles yet: add them under System → LLM.")}
                    </p>
                  )}
                  {profiles.map((p) => (
                    <div key={p.id} className="flex items-center gap-2">
                      <Checkbox
                        id={`client-model-${p.id}`}
                        checked={draft.models.includes(Number(p.id))}
                        onCheckedChange={(v) =>
                          setDraft({
                            ...draft,
                            models:
                              v === true
                                ? [...draft.models, Number(p.id)]
                                : draft.models.filter((m) => m !== Number(p.id)),
                          })
                        }
                      />
                      <Label htmlFor={`client-model-${p.id}`} className="font-normal text-sm">
                        {p.name} <span className="text-muted-foreground">({p.model})</span>
                      </Label>
                    </div>
                  ))}
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="client-notes">{t("Notes")}</Label>
                  <Textarea
                    id="client-notes"
                    rows={2}
                    value={draft.notes}
                    onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
                  />
                </div>
                <Button size="sm" onClick={saveClient} disabled={busy || !draft.name.trim()}>
                  {t("Save")}
                </Button>
              </CardContent>
            </Card>

            {typeof selected === "number" && (
              <AccessList
                clientId={selected}
                accesses={accesses}
                templates={templates}
                onChanged={() => {
                  loadAccesses(selected);
                  loadClients();
                }}
              />
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function AccessList({
  clientId,
  accesses,
  templates,
  onChanged,
}: {
  clientId: number;
  accesses: ClientAccess[];
  templates: AccessTemplate[];
  onChanged: () => void;
}) {
  const [editing, setEditing] = React.useState<ClientAccess | "new" | null>(null);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRoundIcon className="size-4" />
          {t("Accesses")}
        </CardTitle>
        <CardDescription>{t("Connections to this client's infrastructure, created from a template.")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {accesses.length === 0 && <p className="text-muted-foreground text-sm">{t("No accesses yet")}</p>}
        {accesses.map((a) => (
          <AccessRow key={a.id} access={a} templates={templates} onEdit={() => setEditing(a)} onChanged={onChanged} />
        ))}
        {editing ? (
          <AccessForm
            clientId={clientId}
            access={editing === "new" ? null : editing}
            templates={templates}
            onDone={() => {
              setEditing(null);
              onChanged();
            }}
            onCancel={() => setEditing(null)}
          />
        ) : (
          <Button size="sm" variant="outline" onClick={() => setEditing("new")} disabled={templates.length === 0}>
            <PlusIcon className="size-4" />
            {t("New access")}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

function AccessRow({
  access,
  templates,
  onEdit,
  onChanged,
}: {
  access: ClientAccess;
  templates: AccessTemplate[];
  onEdit: () => void;
  onChanged: () => void;
}) {
  const [busy, setBusy] = React.useState(false);
  const [usage, setUsage] = React.useState<AccessUsage[] | null>(null);
  const label = templates.find((x) => x.type === access.type)?.label ?? access.type;

  async function test() {
    setBusy(true);
    try {
      const r = await api.testAccess(access.id);
      if (r.ok) toast.success(t("Connection OK"));
      else toast.error(r.error ?? t("Connection failed"));
      onChanged();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!window.confirm(t("Delete access {name}? Tasks lose it immediately.", { name: access.name }))) return;
    setBusy(true);
    try {
      await api.deleteAccess(access.id);
      onChanged();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function toggleUsage() {
    if (usage) {
      setUsage(null);
      return;
    }
    try {
      setUsage(await api.accessUsage(access.id));
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  return (
    <div className="space-y-2 rounded-lg border p-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="font-medium">{access.name}</span>
        <Badge variant="secondary">{label}</Badge>
        {!access.enabled && <Badge variant="outline">{t("Disabled")}</Badge>}
        {access.last_test_ok === true && <Badge variant="secondary">{t("Test OK")}</Badge>}
        {access.last_test_ok === false && <Badge variant="destructive">{t("Test failed")}</Badge>}
        <span className="text-muted-foreground text-xs">#{access.id}</span>
      </div>
      {access.description && <p className="text-muted-foreground text-xs">{access.description}</p>}
      {access.last_test_ok === false && access.last_test_error && (
        <p className="text-destructive text-xs">{access.last_test_error}</p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={test} disabled={busy}>
          {t("Test connection")}
        </Button>
        <Button size="sm" variant="outline" onClick={onEdit} disabled={busy}>
          {t("Edit")}
        </Button>
        <Button size="sm" variant="ghost" onClick={toggleUsage}>
          {usage ? t("Hide usage log") : t("Usage log")}
        </Button>
        <Button size="sm" variant="ghost" onClick={remove} disabled={busy}>
          {t("Delete")}
        </Button>
      </div>
      {usage && (
        <ul className="space-y-0.5 text-xs">
          {usage.length === 0 && <li className="text-muted-foreground">{t("No uses yet")}</li>}
          {usage.map((u) => (
            <li key={u.id} className={u.ok ? "" : "text-destructive"}>
              {new Date(u.at).toLocaleString()} · {u.action} · {u.actor}
              {u.task_id ? ` · #${u.task_id}` : ""}
              {u.detail ? ` · ${u.detail}` : ""}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function AccessForm({
  clientId,
  access,
  templates,
  onDone,
  onCancel,
}: {
  clientId: number;
  access: ClientAccess | null;
  templates: AccessTemplate[];
  onDone: () => void;
  onCancel: () => void;
}) {
  const [type, setType] = React.useState(access?.type ?? templates[0]?.type ?? "");
  const [name, setName] = React.useState(access?.name ?? "");
  const [description, setDescription] = React.useState(access?.description ?? "");
  const [enabled, setEnabled] = React.useState(access?.enabled ?? true);
  const [values, setValues] = React.useState<Record<string, string>>({ ...(access?.config ?? {}) });
  const [busy, setBusy] = React.useState(false);
  const tpl = templates.find((x) => x.type === type);

  async function save() {
    setBusy(true);
    try {
      if (access) {
        await api.updateAccess(access.id, { name, description, values, enabled });
      } else {
        await api.createAccess({ client_id: clientId, type, name, description, values, enabled });
      }
      toast.success(t("Access saved"));
      onDone();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3 rounded-lg border border-dashed p-3">
      {!access && (
        <div className="space-y-1.5">
          <Label>{t("Template")}</Label>
          <Select value={type} onValueChange={setType}>
            <SelectTrigger className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {templates.map((x) => (
                <SelectItem key={x.type} value={x.type}>
                  {x.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      )}
      {tpl && <p className="text-muted-foreground text-xs">{t(tpl.description)}</p>}
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="access-name">{t("Name")}</Label>
          <Input id="access-name" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="access-desc">{t("Description for the agents")}</Label>
          <Input id="access-desc" value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>
      </div>
      {tpl?.fields.map((f) => {
        const stored = f.kind === "secret" && access?.secret_fields_set.includes(f.key);
        return (
          <div key={f.key} className="space-y-1.5">
            <Label htmlFor={`access-f-${f.key}`}>
              {t(f.label)}
              {f.required && !stored ? " *" : ""}
            </Label>
            {f.kind === "text" ? (
              <Input
                id={`access-f-${f.key}`}
                value={values[f.key] ?? ""}
                onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}
                autoComplete="off"
              />
            ) : (
              <Textarea
                id={`access-f-${f.key}`}
                rows={3}
                className="font-mono text-xs"
                value={values[f.key] ?? ""}
                placeholder={stored ? t("A value is stored. Leave empty to keep it") : ""}
                onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}
                autoComplete="off"
              />
            )}
            {f.help && <p className="text-muted-foreground text-xs">{t(f.help)}</p>}
          </div>
        );
      })}
      <div className="flex items-center gap-2">
        <Switch id="access-enabled" checked={enabled} onCheckedChange={setEnabled} />
        <Label htmlFor="access-enabled" className="font-normal text-sm">
          {t("Enabled")}
        </Label>
      </div>
      <div className="flex gap-2">
        <Button size="sm" onClick={save} disabled={busy || !name.trim() || !tpl}>
          {t("Save")}
        </Button>
        <Button size="sm" variant="ghost" onClick={onCancel}>
          {t("Cancel")}
        </Button>
      </div>
    </div>
  );
}
