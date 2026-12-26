import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { CheckCircle2, Pencil, Save, StickyNote, Trash2, X } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { formatDate } from '../../lib/format';
import type { Note } from '../../types';
import { useAuth } from '../../lib/auth-context';
import {
  Button,
  ConfirmDialog,
  EmptyState,
  ErrorAlert,
  Label,
  LoadingState,
  Notice,
  Textarea,
} from '../../components/ui';
import { Panel, PanelHeader } from './investigation-ui';

const MAX_NOTE_LENGTH = 20000;

export function NotesTab() {
  const { investigationId = '' } = useParams();
  const { me, can } = useAuth();
  const canWrite = can('write_notes');
  const isAdmin = me?.role === 'admin';
  const queryClient = useQueryClient();
  const [content, setContent] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editContent, setEditContent] = useState('');
  const [editError, setEditError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Note | null>(null);

  const queryKey = ['investigation-tab', investigationId, 'notes'];
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) =>
      api.get<{ investigation_id: string; items: Note[]; total: number }>(`/investigations/${investigationId}/notes`, signal),
    enabled: Boolean(investigationId),
  });

  async function refreshRelated() {
    await queryClient.invalidateQueries({ queryKey });
    void queryClient.invalidateQueries({ queryKey: ['investigation-overview', investigationId] });
    void queryClient.invalidateQueries({ queryKey: ['investigation-timeline', investigationId] });
  }

  const createMutation = useMutation({
    mutationFn: (text: string) => api.post<Note>(`/investigations/${investigationId}/notes`, { content: text }),
    onSuccess: async () => {
      setContent('');
      setFormError(null);
      setFeedback('Note saved and added to the timeline.');
      await refreshRelated();
    },
    onError: (error) => {
      setFeedback(null);
      setFormError(errorMessage(error));
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ noteId, text }: { noteId: string; text: string }) => api.patch<Note>(`/notes/${noteId}`, { content: text }),
    onSuccess: async () => {
      setEditingId(null);
      setEditContent('');
      setEditError(null);
      setFeedback('Note updated.');
      await refreshRelated();
    },
    onError: (error) => setEditError(errorMessage(error)),
  });

  const deleteMutation = useMutation({
    mutationFn: (noteId: string) => api.delete<{ message: string }>(`/notes/${noteId}`),
    onSuccess: async () => {
      setDeleteTarget(null);
      setFeedback('Note deleted.');
      await refreshRelated();
    },
  });

  function submitNote(event: FormEvent) {
    event.preventDefault();
    if (createMutation.isPending) return;
    const trimmed = content.trim();
    if (!trimmed) {
      setFormError('Write a note before saving.');
      setFeedback(null);
      return;
    }
    if (trimmed.length > MAX_NOTE_LENGTH) {
      setFormError(`Notes are limited to ${MAX_NOTE_LENGTH} characters.`);
      setFeedback(null);
      return;
    }
    setFormError(null);
    setFeedback(null);
    createMutation.mutate(trimmed);
  }

  function startEdit(note: Note) {
    if (updateMutation.isPending) return;
    setEditingId(note.id);
    setEditContent(note.content);
    setEditError(null);
    setFeedback(null);
  }

  function saveEdit(noteId: string) {
    if (updateMutation.isPending) return;
    const trimmed = editContent.trim();
    if (!trimmed) {
      setEditError('Note content cannot be empty.');
      return;
    }
    if (trimmed.length > MAX_NOTE_LENGTH) {
      setEditError(`Notes are limited to ${MAX_NOTE_LENGTH} characters.`);
      return;
    }
    setEditError(null);
    updateMutation.mutate({ noteId, text: trimmed });
  }

  if (query.isLoading) return <LoadingState label="Loading analyst notes…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const notes = query.data?.items ?? [];
  const busy = createMutation.isPending || updateMutation.isPending || deleteMutation.isPending;

  return (
    <div className="space-y-4">
      <Panel aria-label="Add an analyst note">
        <PanelHeader
          title="Add an analyst note"
          description="Record triage decisions, verification steps, who you contacted, or conclusions. Notes are attributed to your account and written to the audit trail."
        />
        <div className="px-4 py-4 sm:px-5">
          {canWrite ? (
            <form onSubmit={submitNote} className="space-y-2.5">
              <div>
                <Label htmlFor="note-content">Note content</Label>
                <Textarea
                  id="note-content"
                  value={content}
                  onChange={(event) => {
                    setContent(event.target.value);
                    if (feedback) setFeedback(null);
                  }}
                  placeholder="Record triage decisions, verification steps, who you contacted, or conclusions…"
                  maxLength={MAX_NOTE_LENGTH}
                  disabled={createMutation.isPending}
                  className="min-h-[112px]"
                  aria-describedby="note-content-help"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span id="note-content-help" className="text-2xs tabular-nums text-fg-muted">
                  {content.trim().length}/{MAX_NOTE_LENGTH} characters · notes are visible to all authenticated users
                </span>
                <Button type="submit" loading={createMutation.isPending} disabled={!content.trim() || createMutation.isPending}>
                  <StickyNote className="h-4 w-4" aria-hidden="true" /> Save note
                </Button>
              </div>
              {formError ? <ErrorAlert title="Could not save note" message={formError} /> : null}
            </form>
          ) : (
            <Notice tone="slate">Your role is read-only. Analysts and administrators can add and edit notes.</Notice>
          )}
        </div>
      </Panel>

      {feedback ? (
        <Notice tone="sky" className="flex items-center gap-2">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-accent" aria-hidden="true" />
          <span role="status">{feedback}</span>
        </Notice>
      ) : null}

      <section aria-label="Analyst notes">
        <h2 className="mb-2 text-sm font-semibold text-fg">Analyst notes ({notes.length})</h2>
        {notes.length ? (
          <div className="space-y-3">
            {notes.map((note) => {
              const canModify = canWrite && (isAdmin || note.user_id === me?.id);
              const isEditing = editingId === note.id;
              return (
                <article key={note.id} className="rounded-card border border-line bg-panel">
                  <div className="px-4 py-3.5 sm:px-5">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="break-words text-xs font-semibold text-fg">
                            {note.author?.username ?? 'Unknown author'}
                          </span>
                          <span className="rounded-full border border-line bg-panel-raised px-1.5 py-0.5 text-2xs font-semibold uppercase tracking-label text-fg-muted">
                            {note.author?.role ?? 'user'}
                          </span>
                          {me && note.user_id === me.id ? <span className="text-2xs text-fg-muted">(you)</span> : null}
                        </div>
                        <p className="mt-0.5 text-2xs text-fg-muted">
                          <time dateTime={note.created_at ?? undefined}>{formatDate(note.created_at)}</time>
                          {note.updated_at && note.updated_at !== note.created_at ? ` · edited ${formatDate(note.updated_at)}` : ''}
                        </p>
                      </div>
                      {canModify && !isEditing ? (
                        <div className="flex shrink-0 gap-1.5">
                          <Button variant="ghost" size="sm" onClick={() => startEdit(note)} disabled={busy}>
                            <Pencil className="h-3.5 w-3.5" aria-hidden="true" /> Edit
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-critical hover:bg-critical/10 hover:text-critical"
                            onClick={() => setDeleteTarget(note)}
                            disabled={busy}
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Delete
                          </Button>
                        </div>
                      ) : null}
                    </div>

                    {isEditing ? (
                      <div className="mt-3 space-y-2">
                        <Label htmlFor={`edit-note-${note.id}`}>Edit note content</Label>
                        <Textarea
                          id={`edit-note-${note.id}`}
                          aria-label="Edit note content"
                          value={editContent}
                          onChange={(event) => setEditContent(event.target.value)}
                          maxLength={MAX_NOTE_LENGTH}
                          disabled={updateMutation.isPending}
                        />
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-2xs tabular-nums text-fg-muted">
                            {editContent.trim().length}/{MAX_NOTE_LENGTH} characters
                          </span>
                          <div className="flex justify-end gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={updateMutation.isPending}
                              onClick={() => {
                                setEditingId(null);
                                setEditError(null);
                                setEditContent('');
                              }}
                            >
                              <X className="h-3.5 w-3.5" aria-hidden="true" /> Cancel
                            </Button>
                            <Button
                              size="sm"
                              loading={updateMutation.isPending}
                              disabled={!editContent.trim() || updateMutation.isPending}
                              onClick={() => saveEdit(note.id)}
                            >
                              <Save className="h-3.5 w-3.5" aria-hidden="true" /> Save changes
                            </Button>
                          </div>
                        </div>
                        {editError ? <ErrorAlert title="Could not update note" message={editError} /> : null}
                      </div>
                    ) : (
                      <p className="mt-2.5 whitespace-pre-wrap break-words text-sm leading-relaxed text-fg-secondary">{note.content}</p>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        ) : (
          <Panel aria-label="No notes yet">
            <div className="p-4 sm:p-5">
              <EmptyState
                title="No analyst notes yet"
                description="Notes document triage reasoning and verification steps. They are stored with author attribution and appear in the timeline."
              />
            </div>
          </Panel>
        )}
      </section>

      {deleteMutation.isError ? <ErrorAlert title="Could not delete note" message={errorMessage(deleteMutation.error)} /> : null}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="Delete this note?"
        description="The note content is permanently removed. The deletion is recorded in the audit log without the note body."
        confirmLabel="Delete note"
        destructive
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget && !deleteMutation.isPending) deleteMutation.mutate(deleteTarget.id);
        }}
      />
    </div>
  );
}
