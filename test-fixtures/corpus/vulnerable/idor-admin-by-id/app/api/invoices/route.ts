import { createClient } from '@supabase/supabase-js';

const supabaseAdmin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const { data } = await supabaseAdmin.from('invoices').select('*').eq('id', searchParams.get('id')).single();
  return Response.json(data);
}
