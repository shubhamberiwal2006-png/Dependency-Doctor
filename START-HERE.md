# Dependency Doctor ko kaise chalayein

ZIP extract karke **dependency-doctor** folder mein terminal kholo. Python 3.11 ya usse naya version chahiye.

~~~bash
python3 --version
python3 depdoctor.pyz demo --html review.html
~~~

Ab review.html browser mein kholo. Demo ke packages aur advisories fictional hain. **ripple-core** par click karke dekho ki kaunsi dependency usse project mein laayi hai. **Changes** tab mein purani aur nayi versions compare kar sakte ho.

## Apna project check karo

Command mein path apne project ke folder se replace karo.

~~~bash
python3 depdoctor.pyz scan "/home/your-user/my-project" --html project.html
~~~

Default scan offline chalta hai. Supported Python aur npm files se dependencies, missing pins aur conflicts check hote hain. Har run ke liye naya output filename use karo.

## Published advisories ke liye

~~~bash
python3 depdoctor.pyz scan "/home/your-user/my-project" --osv --html online.html
~~~

Is mode mein package names, ecosystems aur exact versions OSV ko jaate hain. Private packages ke liye pehle sharing permission check karo. Code aur passwords bhejne ki zaroorat nahi hai.

Agar command ka exit code 1 aaye toh report kholo aur flagged issues check karo. Exit 2 ka matlab scan ya export complete nahi hua. README mein patch generation aur GitHub Actions ka setup diya hai.
