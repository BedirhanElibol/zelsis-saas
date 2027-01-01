import type { Metadata } from 'next';
import Link from 'next/link';
import { CONTACT_EMAIL } from '@/lib/contact';

export const metadata: Metadata = {
  title: 'Privacy policy for the game',
  description: 'What the Zelsis game keeps on your phone, and what it never collects.',
  alternates: { canonical: '/privacy/game' },
};

const SERIF = { fontFamily: 'Georgia, "Times New Roman", serif' };

/** Privacy page linked from the Google Play and App Store listings of the game. */
export default function GamePrivacy() {
  return (
    <div className="min-h-screen bg-[#0b0806] px-6 py-12 leading-relaxed text-[#d9cdb8]">
      <div className="mx-auto max-w-2xl">
        <Link href="/" className="inline-flex min-h-11 items-center hover:text-white">Zelsis</Link>
        <section className="mt-6 space-y-4">
          <h1 className="text-3xl font-bold text-[#f7ecd7]" style={SERIF}>Privacy policy for Zelsis</h1>
          <p>Last updated: 1 January 2027</p>
          <p>We do not collect any information about you. The game has no account, no ads and no analytics, and we do not run a server for it.</p>
          <h2 className="pt-4 text-xl font-bold text-[#f7ecd7]">What stays on your phone</h2>
          <p>Your language, your progress and the choices you make are saved on your phone. Deleting the game deletes them. If you have your phone’s own backup turned on, Google or Apple may include them in your backup, and we cannot see it.</p>
          <h2 className="pt-4 text-xl font-bold text-[#f7ecd7]">Purchases</h2>
          <p>Google Play or the App Store handles the payment. We never see your name or card details. The game only asks the store which stories you own. The store’s own privacy policy covers what it keeps, and it may show us sales reports.</p>
          <h2 className="pt-4 text-xl font-bold text-[#f7ecd7]">The narrator</h2>
          <p>The story is read aloud by the voice built into your phone. Depending on your phone’s voice settings, that voice service may send the story text over the internet to produce the sound. The game does not use the microphone, the camera or your location, and it cannot see your real messages or photos.</p>
          <h2 className="pt-4 text-xl font-bold text-[#f7ecd7]">Children</h2>
          <p>The stories are not written for children.</p>
          <h2 className="pt-4 text-xl font-bold text-[#f7ecd7]">Contact</h2>
          <p><a href={`mailto:${CONTACT_EMAIL}`} className="inline-flex min-h-11 items-center text-[#f6d27a] underline underline-offset-4">{CONTACT_EMAIL}</a></p>
        </section>
        <section lang="tr" className="mt-16 space-y-4 border-t border-[#2c2118] pt-12">
          <h2 className="text-3xl font-bold text-[#f7ecd7]" style={SERIF}>Zelsis gizlilik politikası</h2>
          <p>Son güncelleme: 1 Ocak 2027</p>
          <p>Hakkında hiçbir bilgi toplamıyoruz. Oyunda hesap, reklam ve kullanım takibi yok. Oyun için çalıştırdığımız bir sunucu da yok.</p>
          <h3 className="pt-4 text-xl font-bold text-[#f7ecd7]">Telefonunda kalanlar</h3>
          <p>Dilin, ilerlemen ve seçimlerin telefonunda saklanır. Oyunu silersen onlar da silinir. Telefonunun kendi yedeklemesi açıksa Google ya da Apple bunları yedeğine ekleyebilir. Biz o yedeği göremeyiz.</p>
          <h3 className="pt-4 text-xl font-bold text-[#f7ecd7]">Satın alma</h3>
          <p>Ödemeyi Google Play ya da App Store alır. Adını ve kart bilgilerini görmeyiz. Oyun mağazaya yalnızca hangi hikâyelerin sende olduğunu sorar. Mağazanın sakladıkları kendi gizlilik politikasına bağlıdır, mağaza bize satış raporu gösterebilir.</p>
          <h3 className="pt-4 text-xl font-bold text-[#f7ecd7]">Anlatıcı</h3>
          <p>Hikâyeyi telefonunun kendi sesi okur. Telefonunun ses ayarına göre bu hizmet, sesi üretmek için hikâyenin metnini internete gönderebilir. Oyun mikrofonu, kamerayı ve konumunu kullanmaz, gerçek mesajlarını ve fotoğraflarını göremez.</p>
          <h3 className="pt-4 text-xl font-bold text-[#f7ecd7]">Çocuklar</h3>
          <p>Hikâyeler çocuklar için yazılmadı.</p>
          <h3 className="pt-4 text-xl font-bold text-[#f7ecd7]">İletişim</h3>
          <p><a href={`mailto:${CONTACT_EMAIL}`} className="inline-flex min-h-11 items-center text-[#f6d27a] underline underline-offset-4">{CONTACT_EMAIL}</a></p>
        </section>
      </div>
    </div>
  );
}
