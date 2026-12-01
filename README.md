To run the example application with functioning mobile push notifications (complete only step 5 for in-app functionality to work), follow these steps:

1) Change the package identifier in the **app/build.gradle** file in Android
   Change team and bundle identifier and App Groups name in iOS for next targets:
    - RnSdkSample
    - MindboxNotificationServiceExtension
    - MindboxNotificationContentExtension

   Tip: app group name template: group.io.maestra.<your_bundle_id>

2) Add your application to a Firebase project, get keys and configure APNs for iOS

3) Copy the **google-services.json** file into the app folder of your project

4) Configure your endpoints in your admin site

5) Set your domain and endpoints in the HomeScreen.tsx within the configuration builder

6) Run the application

7) After 5 minutes check your user in your admin site

8) Run in-app and send mobile push
