import { useEffect, useState } from 'react';
import { supabase } from '../integrations/supabase/client';

export default function Success() {
  const [plan, setPlan] = useState('free');
  useEffect(() => {
    // Paid status is set by the payment webhook on the server; the page only reads it.
    supabase.from('profiles').select('plan').single().then(({ data }) => setPlan(data?.plan ?? 'free'));
  }, []);
  return <h1>Your plan: {plan}</h1>;
}
