import { createClient } from '@supabase/supabase-js';

const supabaseAdmin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export async function GET(request: Request) {
  const token = request.headers.get('authorization')?.replace('Bearer ', '') ?? '';
  const { data: auth } = await supabaseAdmin.auth.getUser(token);
  if (!auth.user) return new Response('Unauthorized', { status: 401 });
  const { searchParams } = new URL(request.url);
  const { data } = await supabaseAdmin
    .from('invoices').select('*')
    .eq('id', searchParams.get('id'))
    .eq('user_id', auth.user.id)
    .single();
  return Response.json(data);
}
