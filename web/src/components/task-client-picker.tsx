"use client";

import * as React from "react";

import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Client, ClientAccess, LLMProfile } from "@/lib/types";

const NONE = "none";

// Task creation (DFIRIA): the client the investigation is for and which of that
// client's accesses its agents may use. Only the selected client's accesses are
// offered; the server refuses any other combination.
export function TaskClientPicker({
  clientId,
  accessIds,
  profiles,
  onChange,
}: {
  clientId: number | undefined;
  accessIds: number[];
  profiles: LLMProfile[];
  onChange: (clientId: number | undefined, accessIds: number[]) => void;
}) {
  const [clients, setClients] = React.useState<Client[]>([]);
  const [accesses, setAccesses] = React.useState<ClientAccess[]>([]);

  React.useEffect(() => {
    api
      .clients()
      .then(setClients)
      .catch(() => setClients([]));
  }, []);

  React.useEffect(() => {
    if (!clientId) {
      setAccesses([]);
      return;
    }
    api
      .accesses(clientId)
      .then((list) => setAccesses(list.filter((a) => a.enabled)))
      .catch(() => setAccesses([]));
  }, [clientId]);

  const client = clients.find((c) => c.id === clientId);
  const approved = client
    ? profiles.filter((p) => client.allowed_llm_profile_ids.includes(Number(p.id))).map((p) => p.name)
    : [];

  return (
    <div className="space-y-2">
      <Select
        value={clientId ? String(clientId) : NONE}
        onValueChange={(v) => onChange(v === NONE ? undefined : Number(v), [])}
      >
        <SelectTrigger id="task-client" className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={NONE}>{t("No client (no accesses)")}</SelectItem>
          {clients.map((c) => (
            <SelectItem key={c.id} value={String(c.id)}>
              {c.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {client && (
        <p className="text-muted-foreground text-xs">
          {approved.length > 0
            ? t("Approved models for this client: {names}. Choose the LLM chain among them.", {
                names: approved.join(", "),
              })
            : t("This client has no approved models yet: set them on the Clients and accesses page.")}
        </p>
      )}
      {client && accesses.length === 0 && (
        <p className="text-muted-foreground text-xs">{t("This client has no enabled accesses.")}</p>
      )}
      {accesses.map((a) => (
        <div key={a.id} className="flex items-center gap-2">
          <Checkbox
            id={`task-access-${a.id}`}
            checked={accessIds.includes(a.id)}
            onCheckedChange={(v) =>
              onChange(clientId, v === true ? [...accessIds, a.id] : accessIds.filter((x) => x !== a.id))
            }
          />
          <Label htmlFor={`task-access-${a.id}`} className="font-normal text-sm">
            {a.name} <span className="text-muted-foreground">({a.type})</span>
          </Label>
        </div>
      ))}
    </div>
  );
}
