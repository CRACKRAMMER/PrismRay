// SPDX-License-Identifier: MPL-2.0

import { useAppStore } from "../store/appStore.ts";
import { Button } from "./ui/button.tsx";
import { ModalDialog } from "./ui/modal-dialog.tsx";

export interface DeleteRequest {
  message: string;
  perform: () => Promise<void>;
}

export function DeleteRecordsDialog({
  request,
  onClose,
}: {
  request: DeleteRequest | null;
  onClose: () => void;
}) {
  const { tr } = useAppStore();
  if (!request) return null;
  return (
    <ModalDialog
      open
      ariaLabel={request.message}
      onClose={onClose}
      className="m-auto w-[min(92vw,24rem)] space-y-4 rounded-xl border border-border bg-card p-4 text-foreground"
    >
      <p className="break-words text-sm">{request.message}</p>
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" onClick={onClose}>
          {tr("action.cancel")}
        </Button>
        <Button
          type="button"
          variant="destructive"
          onClick={() => {
            onClose();
            void request.perform();
          }}
        >
          {tr("action.delete")}
        </Button>
      </div>
    </ModalDialog>
  );
}
