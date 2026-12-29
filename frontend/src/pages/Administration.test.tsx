import {QueryClient,QueryClientProvider} from '@tanstack/react-query';
import {fireEvent,render,screen,within} from '@testing-library/react';
import {MemoryRouter} from 'react-router-dom';
import {afterEach,beforeAll,expect,it,vi} from 'vitest';
import {api} from '../lib/api';
import {AuthContext} from '../lib/auth-context';
import {installDomStubs,makeAuth} from './investigation/workspace-test-utils';
import {UsersPage} from './UsersPage';
import {AuditLogsPage} from './AuditLogsPage';

beforeAll(installDomStubs);
afterEach(()=>vi.restoreAllMocks());
function mount(path='/users'){
 const auth=makeAuth('admin');
 const users=[auth.me!,{...auth.me!,id:'person',username:'sam',role:'viewer'}];
 const get=vi.spyOn(api,'get').mockImplementation(async p=>p.startsWith('/users')?{users,total:2} as any:{
 items:[{id:'event',action:'user_updated',description:'Edited account',user:auth.me,user_id:auth.me!.id,details:{target_user_id:'person',changes:{password_reset:true},nested:{session_token:'do-not-render'}}}],total:1,pages:1,page:1,page_size:25,actions:[]
 } as any);
 render(<QueryClientProvider client={new QueryClient({defaultOptions:{queries:{retry:false}}})}><AuthContext.Provider value={auth}><MemoryRouter initialEntries={[path]}>{path.startsWith('/users')?<UsersPage/>:<AuditLogsPage/>}</MemoryRouter></AuthContext.Provider></QueryClientProvider>);
 return {auth,get};
}
it('links inspected accounts to actor history and separates reset from editing',async()=>{
 mount();fireEvent.click(await screen.findByRole('button',{name:'Inspect sam'}));
 const panel=within(screen.getByRole('dialog'));
 expect(panel.getByRole('link',{name:'View activity'})).toHaveAttribute('href','/audit-logs?user_id=person');
 fireEvent.click(panel.getByText('Reset password'));
 expect(screen.getByLabelText('Confirm password')).toBeVisible();
 expect(screen.getByRole('button',{name:'Confirm reset'})).toBeDisabled();
});
it('prevents self deletion and directs self-service to profile',async()=>{
 const {auth}=mount();fireEvent.click(await screen.findByRole('button',{name:`Inspect ${auth.me!.username}`}));
 const panel=within(screen.getByRole('dialog'));
 expect(panel.getByRole('link',{name:'Change my password'})).toHaveAttribute('href','/profile');
 expect(panel.getByText('Delete account')).toBeDisabled();
});
it('explains role limits',async()=>{
 mount();fireEvent.click(await screen.findByText('Role permissions'));
 expect(screen.getByText('Rebuild campaigns')).toBeVisible();
});
it('returns to the directory with a visible deletion conflict', async () => {
  mount();
  vi.spyOn(api, 'delete').mockRejectedValue(new Error('Deactivate this account instead.'));
  fireEvent.click(await screen.findByRole('button', {name: 'Inspect sam'}));
  fireEvent.click(screen.getByText('Delete account'));
  fireEvent.click(screen.getByText('Delete user'));
  expect(await screen.findByText('Could not delete user')).toBeVisible();
  expect(screen.queryByRole('dialog')).toBeNull();
});
it('sends actor and investigation filters and hides sensitive metadata',async()=>{
 const {get}=mount('/audit-logs?user_id=a&investigation_id=b');
 fireEvent.click(await screen.findByText('Inspect'));
 expect(get.mock.calls.some(([url])=>url.includes('user_id=a')&&url.includes('investigation_id=b'))).toBe(true);
 expect(screen.getByRole('dialog')).toHaveTextContent('sam');
 expect(screen.getByRole('dialog')).not.toHaveTextContent('do-not-render');
});
