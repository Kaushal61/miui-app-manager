package mi.apps;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.os.Bundle;
import android.provider.Settings;

public class M extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String[] targets = {
            "com.android.settings.applications.ManageApplications",
            "com.android.settings.Settings$ManageApplicationsActivity"
        };
        for (String cls : targets) {
            try {
                startActivity(new Intent()
                    .setComponent(new ComponentName("com.android.settings", cls))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                finish();
                return;
            } catch (Exception ignored) {}
        }
        try {
            startActivity(new Intent(Settings.ACTION_MANAGE_ALL_APPLICATIONS_SETTINGS));
        } catch (Exception ignored) {}
        finish();
    }
}
