package mi.apps;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public class M extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        try {
            startActivity(new Intent().setClassName("com.android.settings", "com.android.settings.applications.ManageApplications").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (Exception e) {
            try {
                startActivity(new Intent().setClassName("com.android.settings", "com.android.settings.Settings$ManageApplicationsActivity").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            } catch (Exception e2) {
                try {
                    startActivity(new Intent("android.settings.MANAGE_ALL_APPLICATIONS_SETTINGS"));
                } catch (Exception ignored) {}
            }
        }
        finish();
    }
}
