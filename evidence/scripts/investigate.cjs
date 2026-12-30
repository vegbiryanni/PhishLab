// Run via compose.sh with frontend/node_modules and the four named .eml files.
const {chromium,request,expect}=require('../../frontend/node_modules/@playwright/test');
const fs=require('node:fs'), crypto=require('node:crypto');
const baseURL=process.env.E2E_BASE_URL;
const root='/api/v1';
const user=process.env.E2E_ADMIN_USERNAME, password=process.env.E2E_ADMIN_PASSWORD;
const data={date:new Date().toISOString(),access:[],samples:[]};
async function check(resp,status,action){
  if(resp.status()!==status) throw Error(action+' returned '+resp.status());
  if(action)data.access.push({action,status:resp.status()});
  return resp.json();
}
(async()=>{
  const admin=await request.newContext({baseURL});
  const login=await check(await admin.post(root+'/auth/login',{data:{username:user,password}}),200);
  const headers={'X-CSRF-Token':login.csrf_token};
  const viewer={username:'reviewviewer',role:'viewer',email:'reviewviewer@example.com',password:'Az!7'+crypto.randomBytes(20).toString('hex')};
  await check(await admin.post(root+'/users',{data:viewer}),403,'Create user without CSRF header');
  await check(await admin.post(root+'/users',{headers,data:viewer}),201,'Create viewer with CSRF header');
  const limited=await request.newContext({baseURL});
  await check(await limited.post(root+'/auth/login',{data:{username:viewer.username,password:viewer.password}}),200);
  await check(await limited.get(root+'/users'),403,'Viewer reads user directory');
  await check(await admin.get(root+'/users'),200,'Administrator reads user directory');
  const ids=[];
  for(const name of ['17-campaign-cluster-a','17-campaign-cluster-b','18-campaign-cluster-b','04-microsoft-credential-phish']){
    const file=name+'.eml';
    const result=await check(await admin.post(root+'/analysis/upload',{headers,multipart:{file:{name:file,mimeType:'message/rfc822',buffer:fs.readFileSync('samples/eml/'+file)}}}),201);
    const id=result.investigation.id;
    ids.push(id);
    let status;
    await expect.poll(async()=>{
      status=await check(await admin.get(root+'/analysis/'+id+'/status'),200);
      return status.analysis_status;
    },{timeout:60000}).toMatch(/^completed(_with_warnings)?$/);
    data.samples.push({file,status:status.analysis_status,score:status.risk_score,severity:status.severity});
  }
  const campaigns=await check(await admin.get(root+'/campaigns?page_size=100'),200);
  const group=campaigns.items.find(x=>x.member_count===3);
  expect(group).toBeDefined();
  const detail=await check(await admin.get(root+'/campaigns/'+group.id),200);
  const members=detail.members.map(m=>m.investigation_id);
  if(!ids.slice(0,3).every(x=>members.includes(x))||members.includes(ids[3]))throw Error('Unexpected membership');
  const graph=await check(await admin.get(root+'/campaigns/'+group.id+'/graph'),200);
  data.campaign={members:members.length,unrelatedExcluded:true,sharedTypes:[...new Set(detail.shared_indicators.map(i=>i.indicator_type))].sort(),nodes:graph.nodes.length,membershipEdges:graph.edges.filter(e=>e.data.kind==='membership').length};
  expect(data.campaign.membershipEdges).toBe(3);
  expect(data.campaign.sharedTypes).toEqual(expect.arrayContaining(['url','sha256']));
  console.log(JSON.stringify(data));
  fs.writeFileSync('capture/investigation.json',JSON.stringify(data,null,2));
  const browser=await chromium.launch();
  const page=await browser.newPage({viewport:{width:1440,height:960},storageState:await admin.storageState()});
  for(const [key,path] of [['investigation','/investigations/'+ids[0]],['campaign','/campaigns/'+group.id+'?view=graph']]){
    await page.goto(baseURL+path);
    await page.waitForLoadState('networkidle');
    await expect(page.getByRole('navigation',{name:/primary/i})).toBeVisible();
    await page.screenshot({path:'capture/'+key+'.png',animations:'disabled'});
  }
  await browser.close();
  await admin.dispose();await limited.dispose();
})().catch(e=>{console.error(e.message);process.exit(1)});
