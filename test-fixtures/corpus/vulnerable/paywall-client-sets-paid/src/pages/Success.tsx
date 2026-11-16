import { useEffect } from 'react';
import { supabase } from '../integrations/supabase/client';

export default function Success() {
  useEffect(() => {
    supabase.auth.getUser().then(({ data }) => {
      if (data.user) supabase.from('profiles').update({ plan: 'pro' }).eq('id', data.user.id);
    });
  }, []);
  return <h1>Thanks for upgrading!</h1>;
}
