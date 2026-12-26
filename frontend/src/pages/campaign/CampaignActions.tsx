import { useRef, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { Pencil, Trash2, UserPlus } from 'lucide-react';
import { Button, ErrorAlert, Input, Label, Modal, Notice, Select, Textarea } from '../../components/ui';
import { api, errorMessage } from '../../lib/api';
import { useAuth } from '../../lib/auth-context';
import { titleCase } from '../../lib/format';
import type { CampaignDetailResponse, CampaignMember } from '../../types';

const titles = {
  edit: 'Edit campaign',
  add: 'Add investigation',
  remove: 'Remove member',
  delete: 'Delete campaign',
};
type Action = keyof typeof titles;

export function CampaignActions({
  detail,
  remove,
  onCancelRemove,
}: {
  detail: CampaignDetailResponse;
  remove: CampaignMember | null;
  onCancelRemove: () => void;
}) {
  const { can } = useAuth();
  const navigate = useNavigate();
  const client = useQueryClient();
  const { campaign, members } = detail;
  const path = `/campaigns/${campaign.id}`;
  const [dialog, setDialog] = useState<Action | null>(null);
  const action = remove ? 'remove' : dialog;
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [status, setStatus] = useState('');
  const [id, setId] = useState('');
  const [reason, setReason] = useState('');
  const busy = useRef(false);
  const changes = {
    ...(name.trim() !== campaign.campaign_name && { campaign_name: name.trim() }),
    ...(description.trim() !== (campaign.description ?? '') && { description: description.trim() }),
    ...(status !== campaign.status && { status }),
  };
  const mutation = useMutation({
    mutationFn: async (kind: Action) => {
      if (kind === 'edit') return api.patch(path, changes);
      if (kind === 'add')
        return api.post(`${path}/members`, { investigation_id: id.trim(), reason: reason.trim() || undefined });
      if (kind === 'remove') return api.delete(`${path}/members/${remove?.investigation_id}`);
      return api.delete(path);
    },
    onSuccess: async (_, kind) => {
      const deleted = kind === 'delete' || (kind === 'remove' && members.length === 1);
      if (deleted) navigate('/campaigns', { replace: true });
      const keys = [
        'campaigns',
        'dashboard',
        'investigations',
        'investigation',
        'investigation-overview',
        'investigation-timeline',
      ];
      await Promise.all([
        ...keys.map((key) => client.invalidateQueries({ queryKey: [key] })),
        ...['campaign', 'campaign-graph'].map((key) =>
          client.invalidateQueries({
            queryKey: [key, campaign.id],
            refetchType: deleted ? 'none' : 'active',
          }),
        ),
      ]);
      onCancelRemove();
      setDialog(null);
    },
    onSettled: () => {
      busy.current = false;
    },
  });
  if (!can('manage_campaigns')) return null;
  const pending = mutation.isPending;
  function open(kind: Action) {
    mutation.reset();
    setName(campaign.campaign_name);
    setDescription(campaign.description ?? '');
    setStatus(campaign.status);
    setId('');
    setReason('');
    setDialog(kind);
  }
  function close() {
    if (busy.current) return;
    mutation.reset();
    onCancelRemove();
    setDialog(null);
  }
  const invalid =
    (action === 'edit' && (name.trim().length < 2 || !Object.keys(changes).length)) ||
    (action === 'add' && !id.trim());
  function confirm() {
    if (!action || invalid || busy.current) return;
    busy.current = true;
    mutation.mutate(action);
  }
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => open('edit')}>
        <Pencil size={14} />
        Edit campaign
      </Button>
      <Button size="sm" onClick={() => open('add')}>
        <UserPlus size={14} />
        Add member
      </Button>
      <Button size="sm" variant="ghost" className="text-critical" onClick={() => open('delete')}>
        <Trash2 size={14} />
        Delete
      </Button>
      {action && (
        <Modal
          open
          onOpenChange={(next) => {
            if (!next) close();
          }}
          title={titles[action]}
          description={`${campaign.campaign_number} · ${campaign.campaign_name}`}
          footer={
            <>
              <Button variant="outline" onClick={close} disabled={pending}>
                Cancel
              </Button>
              <Button
                variant={action === 'delete' || action === 'remove' ? 'danger' : 'primary'}
                onClick={confirm}
                loading={pending}
                disabled={invalid}
              >
                {action === 'edit' ? 'Save changes' : titles[action]}
              </Button>
            </>
          }
        >
          <div className="space-y-4 break-words text-sm text-fg-secondary">
            {action === 'edit' && (
              <>
                <div>
                  <Label htmlFor="campaign-name">Campaign name</Label>
                  <Input
                    id="campaign-name"
                    maxLength={255}
                    value={name}
                    disabled={pending}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
                <div>
                  <Label htmlFor="campaign-edit-status">Status</Label>
                  <Select
                    id="campaign-edit-status"
                    value={status}
                    disabled={pending}
                    onChange={(e) => setStatus(e.target.value)}
                  >
                    {['potential', 'confirmed', 'monitoring', 'closed'].map((s) => (
                      <option value={s} key={s}>
                        {titleCase(s)}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <Label htmlFor="campaign-description">Description</Label>
                  <Textarea
                    id="campaign-description"
                    rows={5}
                    maxLength={4000}
                    value={description}
                    disabled={pending}
                    onChange={(e) => setDescription(e.target.value)}
                  />
                </div>
                <Notice tone="slate">A campaign rebuild resets these edits.</Notice>
              </>
            )}
            {action === 'add' && (
              <>
                <p>
                  Use the UUID from the investigation address. Analysis must be complete and the investigation must
                  be unassigned to any campaign.
                </p>
                <div>
                  <Label htmlFor="add-member-id">Investigation UUID</Label>
                  <Input
                    id="add-member-id"
                    value={id}
                    disabled={pending}
                    onChange={(e) => setId(e.target.value)}
                  />
                </div>
                <div>
                  <Label htmlFor="add-member-reason">Reason for grouping (optional)</Label>
                  <Textarea
                    id="add-member-reason"
                    maxLength={1000}
                    value={reason}
                    disabled={pending}
                    onChange={(e) => setReason(e.target.value)}
                  />
                </div>
              </>
            )}
            {remove && (
              <>
                <p>
                  Remove {remove.investigation?.investigation_number || remove.investigation_id} from this
                  campaign? The investigation and its findings will be kept.
                </p>
                {members.length === 1 && (
                  <Notice tone="rose">Removing the last member also deletes this campaign.</Notice>
                )}
              </>
            )}
            {action === 'delete' && (
              <Notice tone="rose">
                Permanently delete this campaign and all its membership links? Investigations and findings will be
                kept.
              </Notice>
            )}
            {mutation.isError && <ErrorAlert message={errorMessage(mutation.error)} />}
          </div>
        </Modal>
      )}
    </>
  );
}
