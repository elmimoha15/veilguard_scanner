import { doc, getDoc } from 'firebase/firestore';
import { db } from './firebase';

export async function isProUser(uid) {
  const snap = await getDoc(doc(db, 'users', uid));
  return snap.data()?.isPro === true;
}
