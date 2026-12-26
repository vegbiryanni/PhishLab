import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { act } from 'react';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../../lib/api';
import type { Note } from '../../types';
import { NotesTab } from './NotesTab';
import { INVESTIGATION_ID, NOTE_MINE, NOTE_OTHER, NOTES_TAB } from './workspace-fixtures';
import { installDomStubs, renderTab } from './workspace-test-utils';

beforeAll(installDomStubs);

afterEach(() => {
  vi.restoreAllMocks();
});

function mockNotesGet(data: unknown = NOTES_TAB) {
  return vi.spyOn(api, 'get').mockResolvedValue(data as any);
}

describe('Notes tab', () => {
  it('renders notes with author, role, timestamps and edit attribution', async () => {
    const get = mockNotesGet();
    renderTab(<NotesTab />, { path: `/investigations/${INVESTIGATION_ID}/notes` });

    expect(await screen.findByText('Analyst notes (2)')).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/notes`, expect.anything());
    expect(screen.getByText('Add an analyst note')).toBeInTheDocument();

    const first = screen.getByText(NOTE_OTHER.content).closest('article') as HTMLElement;
    expect(within(first).getByText('otheranalyst')).toBeInTheDocument();
    expect(within(first).getByText('analyst')).toBeInTheDocument();
    expect(within(first).queryByText('(you)')).not.toBeInTheDocument();
    expect(within(first).queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(within(first).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();

    const mine = screen.getByText(NOTE_MINE.content).closest('article') as HTMLElement;
    expect(within(mine).getAllByText('analyst')).toHaveLength(2);
    expect(within(mine).getByText('(you)')).toBeInTheDocument();
    expect(within(mine).getByText(/edited/)).toBeInTheDocument();
    expect(within(mine).getByRole('button', { name: 'Edit' })).toBeInTheDocument();
    expect(within(mine).getByRole('button', { name: 'Delete' })).toBeInTheDocument();
  });

  it('validates blank notes, prevents duplicate submissions while pending, then confirms and refreshes related data', async () => {
    mockNotesGet();
    let resolvePost: (note: Note) => void = () => undefined;
    const pending = new Promise<Note>((resolve) => {
      resolvePost = resolve;
    });
    const post = vi.spyOn(api, 'post').mockReturnValue(pending);
    const user = userEvent.setup();
    const { queryClient } = renderTab(<NotesTab />, { path: `/investigations/${INVESTIGATION_ID}/notes` });
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    expect(await screen.findByText('Analyst notes (2)')).toBeInTheDocument();
    const textarea = screen.getByLabelText('Note content');
    const save = screen.getByRole('button', { name: /Save note/ });
    expect(save).toBeDisabled();

    // The form itself still refuses a blank submission even if invoked directly.
    fireEvent.submit(textarea.closest('form') as HTMLFormElement);
    expect(await screen.findByText('Write a note before saving.')).toBeInTheDocument();
    expect(post).not.toHaveBeenCalled();

    await user.type(textarea, '   ');
    expect(save).toBeDisabled();
    expect(screen.getByText(/0\/20000 characters/)).toBeInTheDocument();

    const text = '  Contacted the gateway team and requested a sender block.  ';
    await user.clear(textarea);
    await user.type(textarea, text);
    expect(save).toBeEnabled();
    await user.click(save);

    await waitFor(() =>
      expect(post).toHaveBeenCalledWith(`/investigations/${INVESTIGATION_ID}/notes`, {
        content: 'Contacted the gateway team and requested a sender block.',
      }),
    );
    expect(post).toHaveBeenCalledTimes(1);
    expect(save).toBeDisabled();
    expect(save).toHaveAttribute('aria-busy', 'true');
    expect(textarea).toBeDisabled();

    // A second submit attempt while the first is in flight is ignored.
    fireEvent.submit(textarea.closest('form') as HTMLFormElement);
    expect(post).toHaveBeenCalledTimes(1);

    await act(async () => {
      resolvePost({
        id: 'note-new',
        investigation_id: INVESTIGATION_ID,
        user_id: 'user-1',
        author: { id: 'user-1', username: 'analyst', role: 'analyst' },
        content: 'Contacted the gateway team and requested a sender block.',
        created_at: '2026-12-21T12:00:00Z',
        updated_at: '2026-12-21T12:00:00Z',
      });
    });

    expect(await screen.findByText('Note saved and added to the timeline.')).toBeInTheDocument();
    expect(textarea).toHaveValue('');
    await waitFor(() =>
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: ['investigation-tab', INVESTIGATION_ID, 'notes'],
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ['investigation-overview', INVESTIGATION_ID],
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ['investigation-timeline', INVESTIGATION_ID],
    });
  });

  it('keeps the typed note and shows an API error when creation fails', async () => {
    mockNotesGet();
    const post = vi
      .spyOn(api, 'post')
      .mockRejectedValue(new ApiError(500, 'note_save_failed', 'Notes service is temporarily unavailable'));
    const user = userEvent.setup();
    renderTab(<NotesTab />, { path: `/investigations/${INVESTIGATION_ID}/notes` });

    expect(await screen.findByText('Analyst notes (2)')).toBeInTheDocument();
    const textarea = screen.getByLabelText('Note content');
    await user.type(textarea, 'Keep this draft after the failure.');
    await user.click(screen.getByRole('button', { name: /Save note/ }));

    expect(post).toHaveBeenCalledTimes(1);
    expect(await screen.findByText('Could not save note')).toBeInTheDocument();
    expect(screen.getByText('Notes service is temporarily unavailable')).toBeInTheDocument();
    expect(textarea).toHaveValue('Keep this draft after the failure.');
    expect(screen.queryByText('Note saved and added to the timeline.')).not.toBeInTheDocument();
  });

  it('edits an owned note in place, sends trimmed content and shows confirmation feedback', async () => {
    mockNotesGet();
    const patch = vi.spyOn(api, 'patch').mockResolvedValue({
      ...NOTE_MINE,
      content: 'Updated triage conclusion.',
      updated_at: '2026-12-21T13:00:00Z',
    } as any);
    const user = userEvent.setup();
    const { queryClient } = renderTab(<NotesTab />, { path: `/investigations/${INVESTIGATION_ID}/notes` });
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    expect(await screen.findByText('Analyst notes (2)')).toBeInTheDocument();
    const mine = screen.getByText(NOTE_MINE.content).closest('article') as HTMLElement;
    await user.click(within(mine).getByRole('button', { name: 'Edit' }));

    const editor = within(mine).getByLabelText('Edit note content');
    expect(editor).toHaveValue(NOTE_MINE.content);
    await user.clear(editor);
    expect(within(mine).getByRole('button', { name: /Save changes/ })).toBeDisabled();

    await user.type(editor, '  Updated triage conclusion.  ');
    await user.click(within(mine).getByRole('button', { name: /Save changes/ }));

    await waitFor(() =>
      expect(patch).toHaveBeenCalledWith('/notes/note-mine', { content: 'Updated triage conclusion.' }),
    );
    expect(await screen.findByText('Note updated.')).toBeInTheDocument();
    expect(within(mine).queryByLabelText('Edit note content')).not.toBeInTheDocument();
    await waitFor(() =>
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: ['investigation-tab', INVESTIGATION_ID, 'notes'],
      }),
    );
  });

  it('disables saving blank or whitespace-only edits and can cancel', async () => {
    mockNotesGet();
    const user = userEvent.setup();
    renderTab(<NotesTab />, { path: `/investigations/${INVESTIGATION_ID}/notes` });

    expect(await screen.findByText('Analyst notes (2)')).toBeInTheDocument();
    const mine = screen.getByText(NOTE_MINE.content).closest('article') as HTMLElement;
    const patch = vi.spyOn(api, 'patch');
    await user.click(within(mine).getByRole('button', { name: 'Edit' }));
    const editor = within(mine).getByLabelText('Edit note content');
    await user.clear(editor);

    // Save is disabled for blank or whitespace-only content; the edit form is still cancelable.
    expect(within(mine).getByRole('button', { name: /Save changes/ })).toBeDisabled();
    await user.type(editor, '   ');
    expect(within(mine).getByRole('button', { name: /Save changes/ })).toBeDisabled();
    await user.click(within(mine).getByRole('button', { name: 'Cancel' }));
    expect(within(mine).queryByLabelText('Edit note content')).not.toBeInTheDocument();
    expect(patch).not.toHaveBeenCalled();
  });

  it('deletes an owned note only after confirmation and refreshes related queries', async () => {
    mockNotesGet();
    const del = vi.spyOn(api, 'delete').mockResolvedValue({ message: 'Note deleted' } as any);
    const user = userEvent.setup();
    const { queryClient } = renderTab(<NotesTab />, { path: `/investigations/${INVESTIGATION_ID}/notes` });
    const invalidateSpy = vi.spyOn(queryClient, 'invalidateQueries');

    expect(await screen.findByText('Analyst notes (2)')).toBeInTheDocument();
    const mine = screen.getByText(NOTE_MINE.content).closest('article') as HTMLElement;
    await user.click(within(mine).getByRole('button', { name: 'Delete' }));

    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Delete this note?')).toBeInTheDocument();
    expect(del).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: 'Delete note' }));

    await waitFor(() => expect(del).toHaveBeenCalledWith('/notes/note-mine'));
    expect(await screen.findByText('Note deleted.')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ['investigation-tab', INVESTIGATION_ID, 'notes'],
    });
  });

  it('gives viewers a read-only notice without note creation or modification controls', async () => {
    mockNotesGet();
    renderTab(<NotesTab />, { role: 'viewer', path: `/investigations/${INVESTIGATION_ID}/notes` });

    expect(await screen.findByText('Analyst notes (2)')).toBeInTheDocument();
    expect(
      screen.getByText('Your role is read-only. Analysts and administrators can add and edit notes.'),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText('Note content')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Save note/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    expect(screen.getByText(NOTE_OTHER.content)).toBeInTheDocument();
    expect(screen.getByText(NOTE_MINE.content)).toBeInTheDocument();
  });

  it('shows an empty state while keeping the note form for permitted roles', async () => {
    mockNotesGet({ ...NOTES_TAB, items: [], total: 0 });
    renderTab(<NotesTab />, { path: `/investigations/${INVESTIGATION_ID}/notes` });

    expect(await screen.findByText('No analyst notes yet')).toBeInTheDocument();
    expect(screen.getByLabelText('Note content')).toBeInTheDocument();
  });

  it('surfaces a loading error with retry when notes cannot be fetched', async () => {
    vi.spyOn(api, 'get').mockRejectedValue(new ApiError(503, 'unavailable', 'Notes could not be loaded'));
    renderTab(<NotesTab />, { path: `/investigations/${INVESTIGATION_ID}/notes` });

    expect(await screen.findByText('Notes could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument();
  });
});
